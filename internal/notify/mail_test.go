package notify

// @feature:notifications

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
)

// A new device, a knock and a notice must be told apart at a glance: their
// own icon in the subject, badge, and colour in the HTML.
func TestMailKindsLookDifferent(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.OnAudit(audit.Event{Event: "enrollment.redeem", Outcome: audit.Success, Resource: "device:dev_ada", Attrs: map[string]any{"client_ip": "203.0.113.7"}})
	n.OnAudit(audit.Event{Event: "firewall.knock_open", Outcome: audit.Success, Resource: "knock:kn_ada", Attrs: map[string]any{"addr": "198.51.100.5"}})
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := n.Test(context.Background(), "ada@example.com"); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != 3 {
		t.Fatalf("got %d e-mails", len(m.msgs))
	}
	want := []struct{ kind, title string }{{kindDevice, "New device joined"}, {kindKnock, "Knock opened 198.51.100.5"}, {kindNotice, "Test e-mail"}}
	seen := map[string]bool{}
	for i, w := range want {
		got, k := m.msgs[i], kinds[w.kind]
		if !strings.HasPrefix(got.subject, k.icon+" [RemoteHound] "+w.title) {
			t.Errorf("subject %d: %q", i, got.subject)
		}
		if !strings.Contains(got.html, k.label) || !strings.Contains(got.html, "background:"+k.strong) || got.body == "" {
			t.Errorf("e-mail %d (%s) lacks its badge or colour", i, w.kind)
		}
		seen[k.strong+k.icon] = true
	}
	if len(seen) != 3 {
		t.Fatal("two kinds share a look")
	}
	if !strings.Contains(m.msgs[0].html, `href="https://rh.example.com/devices/dev_ada"`) || !strings.Contains(m.msgs[0].html, "203.0.113.7") {
		t.Fatalf("device e-mail lacks its facts or button:\n%s", m.msgs[0].html)
	}
}

// Firewall e-mails say whose knock or entry it is: the device by name (not
// its ID), whether the knock was the device's automatic one, the previous
// address, and a button to the device. A resource deleted since is marked.
func TestFirewallMailsNameTheDevice(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.Describe = func(r string) string {
		return map[string]string{"device:dev_axa": "axa (linux, group VMs)", "group:grp_vms": "VMs",
			"knock:kn_auto": "the device's automatic knock"}[r]
	}
	n.OnAudit(audit.Event{Event: "firewall.knock_open", Outcome: audit.Success, Resource: "knock:kn_auto",
		Attrs: map[string]any{"addr": "198.51.100.5", "device_id": "dev_axa", "auto": true, "previous_addr": "203.0.113.9", "label": "auto"}})
	n.OnAudit(audit.Event{Event: "firewall.entry_create", Outcome: audit.Success, Resource: "firewall_entry:fw_1",
		Attrs: map[string]any{"cidr": "198.51.100.0/24", "group_id": "grp_vms", "label": "office"}})
	n.OnAudit(audit.Event{Event: "firewall.knock_create", Outcome: audit.Success, Resource: "knock:kn_gone",
		Attrs: map[string]any{"device_id": "dev_gone", "label": "travel"}})
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != 3 {
		t.Fatalf("got %d e-mails", len(m.msgs))
	}
	knock, entry, created := m.msgs[0], m.msgs[1], m.msgs[2]
	if !strings.Contains(knock.subject, "Knock opened 198.51.100.5 for axa (linux, group VMs)") {
		t.Errorf("knock subject %q", knock.subject)
	}
	for _, want := range []string{"automatic", "203.0.113.9", `href="https://rh.example.com/devices/dev_axa?tab=firewall"`} {
		if !strings.Contains(knock.html, want) {
			t.Errorf("knock e-mail lacks %q", want)
		}
	}
	if strings.Contains(knock.body, "dev_axa (") || strings.Contains(knock.body, "kn_auto") {
		t.Errorf("knock e-mail shows raw IDs:\n%s", knock.body)
	}
	if !strings.Contains(entry.subject, "for group VMs") || !strings.Contains(entry.body, "office") {
		t.Errorf("entry e-mail: %q\n%s", entry.subject, entry.body)
	}
	if !strings.Contains(created.body, "dev_gone (no longer exists)") || !strings.Contains(created.subject, "travel") {
		t.Errorf("deleted device not marked: %q\n%s", created.subject, created.body)
	}
}

// Device names come from the device: they are escaped in the HTML.
func TestMailHTMLEscapesValues(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.Describe = func(string) string { return `<img src=x onerror="alert(1)">` }
	n.OnAudit(audit.Event{Event: "device.create", Outcome: audit.Success, Resource: "device:dev_x", UserEmail: "ada@example.com"})
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != 1 || strings.Contains(m.msgs[0].html, "<img") || !strings.Contains(m.msgs[0].html, "&lt;img") {
		t.Fatalf("unescaped: %+v", m.msgs)
	}
}

func TestMessageIsMultipartWithTextAndHTML(t *testing.T) {
	long := strings.Repeat("x", 3000)
	raw, err := Message("RemoteHound <rh@example.com>", "ada@example.com", "s", "plain line", "<p>"+long+"</p>", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(raw), "\r\n") {
		if len(l) > 998 {
			t.Fatal("a line exceeds SMTP's 998-octet limit")
		}
	}
	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	mt, params, _ := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if mt != "multipart/alternative" {
		t.Fatalf("content type %q", mt)
	}
	r := multipart.NewReader(msg.Body, params["boundary"])
	var types, bodies []string
	for {
		p, err := r.NextPart() // decodes quoted-printable
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		types = append(types, p.Header.Get("Content-Type"))
		bodies = append(bodies, string(b))
	}
	if len(types) != 2 || !strings.HasPrefix(types[0], "text/plain") || !strings.HasPrefix(types[1], "text/html") ||
		!strings.Contains(bodies[0], "plain line") || !strings.Contains(bodies[1], long) {
		t.Fatalf("parts: %v", types)
	}
}

// The e-mail palette is the design tokens' (THEME): resolve design/tokens and
// compare, so a token change cannot leave the e-mails behind.
func TestMailPaletteMatchesTokens(t *testing.T) {
	light, dark := loadTokens(t, "semantic.light.json"), loadTokens(t, "semantic.dark.json")
	check := func(got, tok string, set map[string]string) {
		t.Helper()
		if !strings.EqualFold(set[tok], got) {
			t.Errorf("%s: e-mail has %s, token is %s", tok, got, set[tok])
		}
	}
	for _, k := range kinds {
		check(k.strong, "color."+k.token, light)
		check(k.sub, "color."+k.token+"Subtle", light)
		check(k.darkSub, "color."+k.token+"Subtle", dark)
		on := "color.status.on" + strings.ToUpper(k.token[7:8]) + k.token[8:] + "Subtle"
		check(k.onSub, on, light)
		check(k.darkOnSub, on, dark)
	}
	for _, c := range []struct{ got, tok string }{{cPage, "color.surface.raised"}, {cCard, "color.surface.base"}, {cText, "color.text.primary"},
		{cMuted, "color.text.muted"}, {cLink, "color.text.link"}, {cBorder, "color.border.default"}, {cBrand, "color.brand.primary"}, {cOnStrong, "color.status.onSuccess"}} {
		check(c.got, c.tok, light)
	}
	for _, c := range []struct{ got, tok string }{{cPageDark, "color.surface.base"}, {cCardDark, "color.surface.raised"}, {cTextDark, "color.text.primary"},
		{cMutedDark, "color.text.muted"}, {cLinkDark, "color.text.link"}, {cBorderDark, "color.border.default"}} {
		check(c.got, c.tok, dark)
	}
}

// loadTokens flattens one semantic token file, resolving {references}
// against itself and primitive.json.
func loadTokens(t *testing.T, file string) map[string]string {
	t.Helper()
	dir := filepath.Join("..", "..", "design", "tokens")
	flat := map[string]string{}
	var walk func(pre string, v map[string]any)
	walk = func(pre string, v map[string]any) {
		for k, x := range v {
			o, ok := x.(map[string]any)
			if !ok {
				continue
			}
			if val, ok := o["$value"].(string); ok {
				flat[pre+k] = val
			} else {
				walk(pre+k+".", o)
			}
		}
	}
	for _, f := range []string{"primitive.json", file} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		walk("", v)
	}
	out := map[string]string{}
	for k, v := range flat {
		for i := 0; i < 5 && strings.HasPrefix(v, "{"); i++ {
			v = flat[strings.Trim(v, "{}")]
		}
		out[k] = v
	}
	return out
}
