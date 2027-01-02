package tasks

// @feature:tasks

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestSoftwareInstallSetRules(t *testing.T) {
	si := Lookup(SoftwareInstallTask)
	if si == nil || si.Tab != "software" || si.Level != "catalog" || !si.Idempotent || si.TimeoutSeconds != 3600 || !si.Recurring ||
		!slices.Equal(si.OS, []string{"macos", "linux", "windows"}) {
		t.Fatalf("software.install definition: %+v", si)
	}
	ok := []map[string]string{
		{"bundles": "admin-tools"},
		{"packages": "git,nmap,7zip"},
		{"bundles": "admin-tools,network-tools", "packages": "git"}, // overlap with a bundle is fine: the union is installed
		{"bundles": "", "packages": "net-tools"},
		{"packages": strings.Join(choiceValues(softwarePackages), ",")}, // all 41
	}
	for _, p := range ok {
		if out, fe := si.Validate(p, ""); fe != nil {
			t.Errorf("refused %v: %v", p, fe)
		} else if out["packages"] != p["packages"] || out["bundles"] != p["bundles"] {
			t.Errorf("cleaned %v → %v", p, out)
		}
	}
	bad := []struct {
		p    map[string]string
		code string
	}{
		{map[string]string{}, "REQUIRED"},
		{map[string]string{"bundles": "", "packages": ""}, "REQUIRED"},
		{map[string]string{"packages": "git,git"}, "DUPLICATE"},
		{map[string]string{"packages": "git,emacs"}, "UNKNOWN"},
		{map[string]string{"bundles": "git"}, "UNKNOWN"},          // a package is not a bundle
		{map[string]string{"packages": "admin-tools"}, "UNKNOWN"}, // nor the other way round
		{map[string]string{"packages": "Git"}, "INVALID"},
		{map[string]string{"packages": "git, nmap"}, "INVALID"},
		{map[string]string{"packages": "git,"}, "INVALID"},
		{map[string]string{"packages": ",git"}, "INVALID"},
		{map[string]string{"packages": "-git"}, "INVALID"},
		{map[string]string{"packages": "git;id"}, "INVALID"},
		{map[string]string{"packages": strings.Repeat("a", 32)}, "INVALID"},
		{map[string]string{"packages": strings.Repeat("git,", 64) + "git"}, "INVALID"}, // 65 entries
		{map[string]string{"packages": "git", "extra": "x"}, "UNKNOWN"},
	}
	for _, c := range bad {
		_, fe := si.Validate(c.p, "")
		if len(fe) == 0 || fe[0].Code != c.code {
			t.Errorf("%v: %+v, want %s", c.p, fe, c.code)
		}
	}
	if _, fe := si.Validate(nil, ""); len(fe) != 1 || fe[0].Pointer != "/params/bundles" || fe[0].Detail != "Set at least one of: Bundles, Packages." {
		t.Fatalf("at least one: %+v", fe)
	}
	if _, fe := Lookup("power.set").Validate(map[string]string{"on": "ac"}, ""); len(fe) != 1 || fe[0].Detail != "Set at least one of: Computer sleep, Display sleep, Disk sleep." {
		t.Fatalf("power.set at least one: %+v", fe)
	}
}

func choiceValues(cs []Choice) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Value
	}
	return out
}

func TestCatalogTabsAndWindowsTasks(t *testing.T) {
	want := map[string]string{
		"software.install": "software", "software.update": "software",
		"os.patch": "platform", "system.restart": "platform", "client.update": "platform",
		"power.set": "targeted", "user.add": "targeted", "system.inventory": "targeted", "logs.errors": "targeted", "security.posture": "targeted", "security.scan": "targeted",
		"script": "scripts",
	}
	if len(Catalog) != len(want) {
		t.Fatalf("catalog has %d tasks, want %d", len(Catalog), len(want))
	}
	for _, d := range Catalog {
		if want[d.Name] != d.Tab {
			t.Errorf("%s tab %q, want %q", d.Name, d.Tab, want[d.Name])
		}
		win := slices.Contains(d.OS, "windows")
		if wantWin := d.Name == "software.install" || d.Name == "software.update" || d.Name == "system.restart" || d.Name == LogsErrorsTask || d.Name == PostureTask || d.Name == ScanTask || d.Name == "client.update"; win != wantWin {
			t.Errorf("%s windows=%v (CLIENT_PROTOCOL §12.9)", d.Name, win)
		}
		for _, p := range d.Params {
			if p.Type == "set" && (len(p.Choices) == 0 || p.MaxItems != setMaxItems || p.Pattern != setPattern) {
				t.Errorf("%s.%s: a set needs choices, max_items and the set pattern", d.Name, p.Name)
			}
		}
	}
}

// The allowlist is the protocol's (CLIENT_PROTOCOL §12.8): the bundle table,
// the bundle IDs, the set pattern and, once the clients fill it, the package
// map must all agree with this package, so neither side can drift.
func TestSoftwareAllowlistMatchesProtocol(t *testing.T) {
	b, err := os.ReadFile("../../docs/specs/CLIENT_PROTOCOL.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	start := strings.Index(doc, "### 12.8 ")
	if start < 0 {
		t.Fatal("§12.8 not found")
	}
	sec := doc[start:]
	if end := strings.Index(sec[1:], "\n### "); end > 0 {
		sec = sec[:end+1]
	}
	if !strings.Contains(sec, "`"+setPattern+"`") {
		t.Errorf("§12.8 set rule differs from setPattern %s", setPattern)
	}
	tick := regexp.MustCompile("`([^`]+)`")
	firstCell := func(line string) string {
		cells := strings.Split(line, "|")
		if len(cells) < 3 {
			return ""
		}
		if m := tick.FindStringSubmatch(cells[1]); m != nil {
			return m[1]
		}
		return ""
	}

	// The bundle table.
	docBundles := map[string][]string{}
	var order []string
	inBundles := false
	for _, line := range strings.Split(sec, "\n") {
		switch {
		case strings.HasPrefix(line, "| Bundle |"):
			inBundles = true
			continue
		case inBundles && !strings.HasPrefix(line, "|"):
			inBundles = false
		}
		if !inBundles || strings.HasPrefix(line, "|---") {
			continue
		}
		cells := strings.Split(line, "|")
		id := firstCell(line)
		var pk []string
		for _, m := range tick.FindAllStringSubmatch(cells[2], -1) {
			pk = append(pk, m[1])
		}
		docBundles[id] = pk
		order = append(order, id)
	}
	if !slices.Equal(order, choiceValues(softwareBundles)) {
		t.Fatalf("bundles in §12.8 %v, in Go %v", order, choiceValues(softwareBundles))
	}
	var all []string
	for _, bd := range softwareBundles {
		if !slices.Equal(docBundles[bd.Value], bd.Packages) || !slices.Equal(BundlePackages(bd.Value), bd.Packages) {
			t.Errorf("%s: §12.8 %v, Go %v", bd.Value, docBundles[bd.Value], bd.Packages)
		}
		all = append(all, bd.Packages...)
	}
	// Standalone packages: the "plus `x` … (a standalone package in no bundle)" clause.
	sm := regexp.MustCompile("(?s)every ID of the two bundles below,\\s+plus (.*?) \\(a standalone").FindStringSubmatch(sec)
	if sm == nil {
		t.Fatal("§12.8 standalone packages clause not found")
	}
	for _, x := range tick.FindAllStringSubmatch(sm[1], -1) {
		all = append(all, x[1])
	}
	if !slices.Equal(all, choiceValues(softwarePackages)) || len(all) != 41 {
		t.Errorf("package allowlist %v is not the bundles' packages plus the standalone ones %v", choiceValues(softwarePackages), all)
	}
	if BundlePackages("nope") != nil {
		t.Error("unknown bundle")
	}
	// The parameter list names the same bundle IDs.
	m := regexp.MustCompile("`bundles`: a comma-separated set of bundle IDs: (.*)\\.").FindStringSubmatch(sec)
	if m == nil {
		t.Fatal("§12.8 bundles parameter line not found")
	}
	var named []string
	for _, x := range tick.FindAllStringSubmatch(m[1], -1) {
		named = append(named, x[1])
	}
	if !slices.Equal(named, choiceValues(softwareBundles)) {
		t.Errorf("§12.8 bundles parameter %v, Go %v", named, choiceValues(softwareBundles))
	}
	// The package map: every row's ID is on the allowlist and, once rows
	// exist, every ID has a row.
	var mapped []string
	if i := strings.Index(sec, "**Package map**"); i >= 0 {
		for _, line := range strings.Split(sec[i:], "\n") {
			if id := firstCell(line); id != "" && strings.HasPrefix(line, "|") && !strings.HasPrefix(line, "| ID") {
				mapped = append(mapped, id)
			}
		}
	}
	if len(mapped) > 0 {
		s1, s2 := slices.Clone(mapped), choiceValues(softwarePackages)
		slices.Sort(s1)
		slices.Sort(s2)
		if !slices.Equal(s1, s2) {
			t.Errorf("§12.8 package map IDs %v differ from the allowlist %v", s1, s2)
		}
	}
}
