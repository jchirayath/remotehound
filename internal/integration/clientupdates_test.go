// Signed client updates end to end in-process (ADR-0013): settings, keys and
// upload over the real API, the payload over the real tunnel. The device's own
// check of the signature is in client/test/updates.sh.
//
// @kind:integration
// @feature:settings @feature:tasks
package integration

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/clientsign"
	"github.com/jchirayath/remotehound/internal/clientupdate"
	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

type cuView struct {
	Data struct {
		Offer        bool
		Kinds        string
		Signer       string
		ETag         string
		OwnKeys      []model.ClientUpdateKey `json:"own_keys"`
		ProjectError string                  `json:"project_error"`
		Versions     []struct {
			ID      string
			Version int
			Offered bool
			Reason  string
			Source  string
		}
		Devices []struct {
			ID           string
			State        string
			Reason       string
			OfferVersion int `json:"offer_version"`
		}
	}
}

func signKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := ssh.NewPublicKey(&k.PublicKey)
	return k, string(ssh.MarshalAuthorizedKey(pk))
}

func signedClient(t *testing.T, version int, kind string, by *rsa.PrivateKey) (json.RawMessage, *clientsign.File) {
	t.Helper()
	f, err := clientsign.Sign(fmt.Sprintf("#!/bin/sh\nRH_CLIENT_VERSION=%d\necho update\n", version), kind, []*rsa.PublicKey{&by.PublicKey}, by)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := f.Encode()
	return b, f
}

// getCU leaves out the version built into the server (client/signed/client.json),
// which changes with every release: these tests are about uploaded ones.
func getCU(t *testing.T, h *harness) cuView {
	t.Helper()
	var v cuView
	h.do("GET", "/api/v1/client-updates", nil, 200, &v)
	uploaded := v.Data.Versions[:0]
	for _, x := range v.Data.Versions {
		if x.ID != clientupdate.ProjectID {
			uploaded = append(uploaded, x)
		}
	}
	v.Data.Versions = uploaded
	return v
}

func putKeys(t *testing.T, h *harness, want int, lines ...string) {
	t.Helper()
	h.do("PUT", "/api/v1/client-updates/keys", map[string]any{"public_keys": append([]string{}, lines...)}, want, nil, "If-Match", getCU(t, h).Data.ETag)
}

func TestSignedClientUpdateReachesACatalogDevice(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	key, line := signKey(t)
	id := clientupdate.KeyID(&key.PublicKey)
	ada := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux ver=7 tasks=catalog updates="+id)
	update := map[string]any{"task": "client.update", "params": map[string]string{}, "target": map[string]any{"device_ids": []string{ada.id}}}
	ineligible := func(wantReason string) {
		t.Helper()
		var sch schedRec
		h.do("POST", "/api/v1/tasks/schedules", update, 201, &sch)
		ada.noTask(t)
		if r := runsOf(t, h, "schedule_id="+sch.Data.ID); len(r) != 1 || r[0].Status != "not_eligible" || !strings.Contains(r[0].Reason, wantReason) {
			t.Fatalf("want not_eligible %q: %+v", wantReason, r)
		}
	}

	// Off by default, and "own" needs a key.
	if v := getCU(t, h); v.Data.Offer || v.Data.Kinds != "urgent" || v.Data.Signer != "project" || v.Data.ProjectError != "" {
		t.Fatalf("defaults: %+v", v.Data)
	}
	ineligible("not offered")
	patchSettings(t, h, map[string]any{"client_updates_signer": "own"}, 400)
	patchSettings(t, h, map[string]any{"client_updates_kinds": "everything"}, 400)

	// A file can only be uploaded once its key is in the list.
	v8, f8 := signedClient(t, 8, "release", key)
	h.do("POST", "/api/v1/client-updates/versions", v8, 409, nil)
	putKeys(t, h, 200, line)
	patchSettings(t, h, map[string]any{"client_updates_offer": true, "client_updates_signer": "own"}, 200)
	ineligible("no signed version newer")
	h.do("POST", "/api/v1/client-updates/versions", v8, 201, nil)
	h.do("POST", "/api/v1/client-updates/versions", v8, 409, nil) // a version number is signed once
	other, _ := signKey(t)
	foreign, _ := signedClient(t, 9, "release", other)
	h.do("POST", "/api/v1/client-updates/versions", foreign, 400, nil)
	h.do("POST", "/api/v1/client-updates/versions", map[string]any{"format": "x"}, 400, nil)
	v := getCU(t, h)
	if len(v.Data.Versions) != 1 || !v.Data.Versions[0].Offered || len(v.Data.Devices) != 1 || v.Data.Devices[0].State != "ready" || v.Data.Devices[0].OfferVersion != 8 {
		t.Fatalf("after upload: %+v", v.Data)
	}

	// The device gets exactly what was signed, as client.signed.
	h.do("POST", "/api/v1/tasks/schedules", update, 201, nil)
	out, stderr, err := ada.taskCmd(h, "task-fetch v1 "+ada.nextTask(t), "")
	if err != nil {
		t.Fatalf("fetch: %v %s", err, stderr)
	}
	var p struct {
		Task         string
		Params       map[string]string
		ScriptSHA256 string `json:"script_sha256"`
		ScriptB64    []byte `json:"script_b64"`
		ManifestB64  []byte `json:"manifest_b64"`
		RSA          []byte `json:"signature_rsa_b64"`
		SSH          []byte `json:"signature_ssh_b64"`
	}
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatal(err)
	}
	if p.Task != "client.signed" || len(p.Params) != 0 || p.ScriptSHA256 != "" || string(p.ManifestB64) != f8.Manifest ||
		!bytes.Equal(p.RSA, f8.SignatureRSA) || string(p.SSH) != f8.SignatureSSH || !bytes.Equal(p.ScriptB64, f8.Script) {
		t.Fatalf("payload: task %s params %v", p.Task, p.Params)
	}
	var aud struct {
		Data []struct {
			Attrs map[string]any `json:"attrs"`
		}
	}
	h.do("GET", "/api/v1/audit?page_size=200&event=task.run_fetch", nil, 200, &aud)
	sum := sha256.Sum256([]byte(f8.Manifest))
	if len(aud.Data) != 1 || aud.Data[0].Attrs["manifest"] != "SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:]) || aud.Data[0].Attrs["client_version"] != float64(8) {
		t.Fatalf("the fetch does not name the version: %+v", aud.Data)
	}

	// A file changed on disk is never sent.
	v9, _ := signedClient(t, 9, "release", key)
	h.do("POST", "/api/v1/client-updates/versions", v9, 201, nil)
	for _, x := range getCU(t, h).Data.Versions {
		if x.Version == 9 {
			if err := os.WriteFile(filepath.Join(h.app.Cfg.DataDir, "blobs", clientupdate.BlobNS, x.ID), foreign, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	h.do("POST", "/api/v1/tasks/schedules", update, 201, nil)
	run := ada.nextTask(t)
	if _, stderr, err := ada.taskCmd(h, "task-fetch v1 "+run, ""); err == nil || strings.TrimSpace(stderr) != "not-found" {
		t.Fatalf("a changed file was sent: %q %v", stderr, err)
	}
	// ... and both screens say why, instead of asking for it again and again.
	for _, r := range runsOf(t, h, "device_id="+ada.id) {
		if r.ID == run && (r.Status != "failed" || !strings.Contains(r.Reason, "v9 is missing or damaged")) {
			t.Fatalf("the run of a damaged version: %+v", r)
		}
	}
	for _, x := range getCU(t, h).Data.Versions {
		if x.Offered != (x.Version == 8) || (x.Version == 9) != strings.Contains(x.Reason, "missing or damaged") {
			t.Fatalf("a damaged version on the card: %+v", x)
		}
	}
	// Turning the offer on or off is in the audit log with its values.
	h.do("GET", "/api/v1/audit?page_size=200&event=settings.update", nil, 200, &aud)
	seen := false
	for _, e := range aud.Data {
		seen = seen || e.Attrs["client_updates_before"] == "offer=false kinds=urgent signer=project" && e.Attrs["client_updates_after"] == "offer=true kinds=urgent signer=own"
	}
	if !seen {
		t.Fatalf("settings.update does not say what changed: %+v", aud.Data)
	}
}

// A lower console limit ends a waiting update: it would now send another client
// than the one that was confirmed.
func TestConsoleLimitEndsAWaitingClientUpdate(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	key, line := signKey(t)
	id := clientupdate.KeyID(&key.PublicKey)
	putKeys(t, h, 200, line)
	patchSettings(t, h, map[string]any{"client_updates_offer": true, "client_updates_signer": "own"}, 200)
	v8, _ := signedClient(t, 8, "release", key)
	h.do("POST", "/api/v1/client-updates/versions", v8, 201, nil)
	d := enrollTaskDevice(t, h, grp, "ada-laptop", "agent v2 os=linux ver=7 tasks=custom updates="+id)
	var sch schedRec
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "client.update", "params": map[string]string{}, "target": map[string]any{"device_ids": []string{d.id}}}, 201, &sch)
	run := d.nextTask(t)
	h.do("PUT", "/api/v1/devices/"+d.id+"/tasks", map[string]any{"cap": "catalog"}, 200, nil)
	if r := runsOf(t, h, "schedule_id="+sch.Data.ID); len(r) != 1 || r[0].Status != "not_eligible" || !strings.Contains(r[0].Reason, "console limits") {
		t.Fatalf("after the limit: %+v", r)
	}
	if _, _, err := d.taskCmd(h, "task-fetch v1 "+run, ""); err == nil {
		t.Fatal("the run was still sent")
	}
}

func TestSignedClientUpdateRespectsTheDevice(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	key, line := signKey(t)
	id := clientupdate.KeyID(&key.PublicKey)
	putKeys(t, h, 200, line)
	patchSettings(t, h, map[string]any{"client_updates_offer": true, "client_updates_signer": "own"}, 200)
	v8, _ := signedClient(t, 8, "release", key)
	h.do("POST", "/api/v1/client-updates/versions", v8, 201, nil)

	want := map[string]string{}
	for name, c := range map[string][2]string{
		"ready":     {"ver=7 tasks=catalog updates=" + id, "ready"},
		"off":       {"ver=7 tasks=catalog updates=off", "off"},
		"none":      {"ver=7 tasks=catalog updates=none", "no_key"},
		"other":     {"ver=7 tasks=catalog updates=0123456789ab", "other_key"},
		"malformed": {"ver=7 tasks=catalog updates=" + id + "x", "old_client"},
		"old":       {"ver=6 tasks=catalog", "old_client"},
		"current":   {"ver=8 tasks=catalog updates=" + id, "current"},
	} {
		d := enrollTaskDevice(t, h, grp, "dev-"+name, "agent v2 os=linux "+c[0])
		want[d.id] = c[1]
	}
	for _, d := range getCU(t, h).Data.Devices {
		if d.State != want[d.ID] {
			t.Errorf("%s: state %s, want %s", d.ID, d.State, want[d.ID])
		}
		var pv struct {
			Data struct {
				Eligible []struct {
					DeviceID string `json:"device_id"`
				}
			}
		}
		h.do("POST", "/api/v1/tasks/preview", map[string]any{"task": "client.update", "target": map[string]any{"device_ids": []string{d.ID}}}, 200, &pv)
		ok := len(pv.Data.Eligible) == 1
		if ok != (d.State == "ready") {
			t.Errorf("%s (%s): eligible %v", d.ID, d.State, ok)
		}
	}

	// Before the offer is on, the card already says which devices need something.
	patchSettings(t, h, map[string]any{"client_updates_offer": false}, 200)
	for _, d := range getCU(t, h).Data.Devices {
		w := want[d.ID]
		if w == "ready" {
			w = "not_offered"
		}
		if d.State != w || d.OfferVersion != 0 {
			t.Errorf("offer off, %s: state %s, want %s", d.ID, d.State, w)
		}
	}
	patchSettings(t, h, map[string]any{"client_updates_offer": true}, 200)

	// A device at custom still gets this server's own client.
	cust := enrollTaskDevice(t, h, grp, "dev-custom", "agent v2 os=linux ver=7 tasks=custom updates="+id)
	h.do("POST", "/api/v1/tasks/schedules", map[string]any{"task": "client.update", "params": map[string]string{}, "target": map[string]any{"device_ids": []string{cust.id}}}, 201, nil)
	for _, d := range getCU(t, h).Data.Devices {
		if d.ID == cust.id && (d.State != "not_offered" || !strings.Contains(d.Reason, "own client")) {
			t.Errorf("custom on the card: %+v", d)
		}
	}
	out, _, err := cust.taskCmd(h, "task-fetch v1 "+cust.nextTask(t), "")
	if err != nil || !strings.Contains(out, `"task":"client.update"`) || strings.Contains(out, "manifest_b64") {
		t.Fatalf("custom: %v %.200s", err, out)
	}

	// New devices get the configured keys in their script; taking the keys away
	// changes nothing on enrolled ones.
	var enr struct{ Data struct{ Code string } }
	h.do("POST", "/api/v1/enrollments", map[string]any{"name": "new", "group_id": grp}, 201, &enr)
	script, _ := h.app.Enroll.Script(enr.Data.Code, "192.0.2.1", false, false)
	var set model.Settings
	h.app.Store.View(func(st *model.State) { set = st.Settings })
	if k := clientupdate.EnrollKeys(&set); k == "" || !strings.Contains(script, "RH_UPDATE_KEYS='"+k+"'") {
		t.Fatal("the enrollment script does not carry the configured keys")
	}
	putKeys(t, h, 409) // "own" is chosen: not without a key
}

func TestClientUpdatesDeniedAndConfirmed(t *testing.T) {
	h := start(t)
	grp := newGroup(t, h, "Ops")
	key, line := signKey(t)
	file, _ := signedClient(t, 8, "release", key)

	var op struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp}}, 201, &op)
	o := h.as(op.Data.ID)
	o.do("GET", "/api/v1/client-updates", nil, 403, nil)
	o.do("PUT", "/api/v1/client-updates/keys", map[string]any{"public_keys": []string{line}}, 403, nil, "If-Match", `"1"`)
	o.do("POST", "/api/v1/client-updates/versions", file, 403, nil)
	o.do("DELETE", "/api/v1/client-updates/versions/sgc_doesnotexist0001", nil, 403, nil)

	// Bad keys, a stale ETag and an unknown version are refused before any prompt.
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	putKeys(t, h, 400, "ssh-ed25519 AAAA")
	putKeys(t, h, 400, line, line)
	putKeys(t, h, 400, line, line, line, line, line)
	h.do("PUT", "/api/v1/client-updates/keys", map[string]any{"public_keys": []string{line}}, 412, nil, "If-Match", `"stale"`)
	h.do("DELETE", "/api/v1/client-updates/versions/sgc_doesnotexist0001", nil, 404, nil)

	gate := func(want, method, path string, body any, hdr ...string) (string, []byte) {
		t.Helper()
		st, b := h.call(method, path, body, hdr...)
		id, ch, action := stepUpChallenge(t, st, b)
		if action != want {
			t.Fatalf("%s %s: action %q, want %q", method, path, action, want)
		}
		return id, ch
	}
	etag := getCU(t, h).Data.ETag
	gate("settings.security", "PATCH", "/api/v1/settings", map[string]any{"client_updates_offer": true}, "If-Match", etag)
	gate("settings.security", "PATCH", "/api/v1/settings", map[string]any{"client_updates_kinds": "all"}, "If-Match", etag)
	id, ch := gate("settings.client_updates", "PUT", "/api/v1/client-updates/keys", map[string]any{"public_keys": []string{line}}, "If-Match", etag)
	if len(getCU(t, h).Data.OwnKeys) != 0 {
		t.Fatal("the keys changed without confirmation")
	}
	confirm(t, h, a, id, ch)
	putKeys(t, h, 200, line)
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))
	id, ch = gate("settings.client_updates", "POST", "/api/v1/client-updates/versions", file)
	confirm(t, h, a, id, ch)
	h.do("POST", "/api/v1/client-updates/versions", file, 201, nil)
	ver := getCU(t, h).Data.Versions[0].ID
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))
	id, ch = gate("settings.client_updates", "DELETE", "/api/v1/client-updates/versions/"+ver, nil)
	confirm(t, h, a, id, ch)
	h.do("DELETE", "/api/v1/client-updates/versions/"+ver, nil, 204, nil)
	if _, err := os.Stat(filepath.Join(h.app.Cfg.DataDir, "blobs", clientupdate.BlobNS, ver)); !os.IsNotExist(err) {
		t.Fatal("the file is still there")
	}
	for _, ev := range []string{"client_update.keys", "client_update.upload", "client_update.delete"} {
		if n := auditCountOutcome(h, ev, "success"); n != 1 {
			t.Errorf("%s recorded %d times", ev, n)
		}
	}
}
