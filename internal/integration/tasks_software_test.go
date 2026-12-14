// software.install (CLIENT_PROTOCOL §12.8): the catalog describes its set
// parameters and bundles, the server applies the set rules before anything is
// stored, the device receives package IDs only, and the denied paths hold.
//
// @kind:integration
// @feature:tasks
package integration

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func softwareInstall(params map[string]string, devIDs ...string) map[string]any {
	return map[string]any{"task": "software.install", "params": params, "target": map[string]any{"device_ids": devIDs}}
}

type problem struct {
	Code   string `json:"code"`
	Errors []struct {
		Pointer, Code, Detail string
	} `json:"errors"`
}

func TestTaskSoftwareInstallSetParameters(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux tasks=catalog")

	// The catalog: tab, OS and the set parameters with their choices.
	var cat struct {
		Data []struct {
			Name, Tab  string
			OS         []string `json:"os"`
			AtLeastOne []string `json:"at_least_one"`
			Params     []struct {
				Name, Type, Pattern string
				MaxItems            int `json:"max_items"`
				Choices             []struct {
					Value, Label string
					Packages     []string
				}
			}
		}
	}
	h.do("GET", "/api/v1/tasks/catalog", nil, 200, &cat)
	tabs := map[string]string{}
	found := false
	for _, d := range cat.Data {
		tabs[d.Name] = d.Tab
		if d.Name != "software.install" {
			continue
		}
		found = true
		if !slices.Contains(d.OS, "windows") || !slices.Equal(d.AtLeastOne, []string{"bundles", "packages"}) || len(d.Params) != 2 {
			t.Fatalf("software.install: %+v", d)
		}
		b, p := d.Params[0], d.Params[1]
		if b.Name != "bundles" || b.Type != "set" || p.Name != "packages" || p.Type != "set" || len(p.Choices) != 41 || p.MaxItems != 64 || p.Pattern == "" {
			t.Fatalf("params: %+v", d.Params)
		}
		if len(b.Choices) != 2 || b.Choices[0].Value != "admin-tools" || !slices.Contains(b.Choices[0].Packages, "vscode") || !slices.Contains(b.Choices[1].Packages, "tcpdump") {
			t.Fatalf("bundles: %+v", b.Choices)
		}
	}
	if !found || tabs["software.update"] != "software" || tabs["os.patch"] != "platform" || tabs["system.restart"] != "platform" ||
		tabs["client.update"] != "platform" || tabs["power.set"] != "targeted" || tabs["user.add"] != "targeted" || tabs["script"] != "scripts" {
		t.Fatalf("tabs %v", tabs)
	}

	// Refused before anything is stored, with a field error on the right parameter.
	for _, c := range []struct {
		params  map[string]string
		pointer string
		code    string
	}{
		{map[string]string{"packages": "git,emacs"}, "/params/packages", "UNKNOWN"},
		{map[string]string{"packages": "git,nmap,git"}, "/params/packages", "DUPLICATE"},
		{map[string]string{"bundles": "office-tools"}, "/params/bundles", "UNKNOWN"},
		{map[string]string{"packages": "git; reboot"}, "/params/packages", "INVALID"},
		{map[string]string{"bundles": "", "packages": ""}, "/params/bundles", "REQUIRED"},
		{map[string]string{}, "/params/bundles", "REQUIRED"},
	} {
		var pr problem
		h.do("POST", "/api/v1/tasks/schedules", softwareInstall(c.params, ada.id), 400, &pr)
		if len(pr.Errors) != 1 || pr.Errors[0].Pointer != c.pointer || pr.Errors[0].Code != c.code {
			t.Errorf("%v: %+v, want %s %s", c.params, pr, c.pointer, c.code)
		}
	}
	if rs := runsOf(t, h, ""); len(rs) != 0 {
		t.Fatalf("a refused schedule created runs: %+v", rs)
	}
	ada.noTask(t)

	// Valid: the device gets package IDs as given, and the task's own time limit.
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", softwareInstall(map[string]string{"bundles": "admin-tools,network-tools", "packages": "git,httpie"}, ada.id), 201, &sch)
	run := ada.nextTask(t)
	out, stderr, err := ada.taskCmd(h, "task-fetch v1 "+run, "")
	if err != nil {
		t.Fatalf("fetch: %v %s", err, stderr)
	}
	var p struct {
		Task    string
		Params  map[string]string
		Timeout int `json:"timeout_seconds"`
	}
	if json.Unmarshal([]byte(out), &p) != nil || p.Task != "software.install" || p.Params["bundles"] != "admin-tools,network-tools" ||
		p.Params["packages"] != "git,httpie" || len(p.Params) != 2 || p.Timeout != 3600 {
		t.Fatalf("payload %q", out)
	}
	if auditCount(h, "task.create", "task:"+sch.Data.ID) != 1 {
		t.Fatal("task.create not audited")
	}
}

func TestTaskSoftwareInstallDeniedPaths(t *testing.T) {
	h := start(t)
	ops, lab := newGroup(t, h, "Ops"), newGroup(t, h, "Lab")
	ada := enrollTaskDevice(t, h, ops, "ada-laptop", "agent v2 os=linux tasks=catalog")
	labDev := enrollTaskDevice(t, h, lab, "lab-box", "agent v2 os=linux tasks=catalog")
	var op, viewer struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &op)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{ops}}, 201, &viewer)
	body := softwareInstall(map[string]string{"bundles": "network-tools"}, ada.id)

	// A viewer has no task access at all; an operator cannot run tasks
	// unless an admin allows it.
	h.as(viewer.Data.ID).do("POST", "/api/v1/tasks/schedules", body, 403, nil)
	h.as(viewer.Data.ID).do("GET", "/api/v1/tasks/catalog", nil, 403, nil)
	h.as(op.Data.ID).do("POST", "/api/v1/tasks/schedules", body, 403, nil)
	ada.noTask(t)

	// Allowed: their own group's devices only; another group's device is not
	// a valid target for them.
	setOperatorsRun(t, h, true)
	h.as(op.Data.ID).do("POST", "/api/v1/tasks/schedules", softwareInstall(map[string]string{"bundles": "network-tools"}, labDev.id), 400, nil)
	labDev.noTask(t)
	var pr problem
	h.as(op.Data.ID).do("POST", "/api/v1/tasks/schedules", softwareInstall(map[string]string{"packages": "nmap,nmap"}, ada.id), 400, &pr)
	if len(pr.Errors) != 1 || pr.Errors[0].Code != "DUPLICATE" {
		t.Fatalf("operator duplicate: %+v", pr)
	}
	h.as(op.Data.ID).do("POST", "/api/v1/tasks/schedules", body, 201, nil)
	ada.nextTask(t)
	if !auditHas(t, h, "authz.denied", "denied") {
		t.Fatal("denials not audited")
	}
	for _, r := range runsOf(t, h, "") {
		if r.DeviceID == labDev.id || !strings.HasPrefix(r.Status, "sent") {
			t.Fatalf("unexpected run %+v", r)
		}
	}
}
