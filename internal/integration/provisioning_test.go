package integration

// Provisioning codes (ADR-0011) end to end: reusable enrollment for build
// scripts — use counting (and the race on the last use), expiry, revocation,
// the machine type, replacing the old entry of a rebuilt machine (only the
// offline, provisioned, same-group one), the header form of GET /e, admin-only
// access with step-up, and the code never reaching audit or the list.
//
// @kind:integration
// @feature:provisioning @feature:enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

type provCreated struct {
	Data struct {
		ID                string `json:"id"`
		Code              string `json:"code"`
		Command           string `json:"command"`
		CommandUnattended string `json:"command_unattended"`
		MaxUses           int    `json:"max_uses"`
		UsesLeft          int    `json:"uses_left"`
		State             string `json:"state"`
		TaskCap           string `json:"task_cap"`
		GroupID           string `json:"group_id"`
		CodeHint          string `json:"code_hint"`
	} `json:"data"`
}

// startProv is a harness behind a trusted proxy (127.0.0.1), so each
// enrollment can come from its own address and the per-address public rate
// limit (30/min) does not decide the tests.
func startProv(t *testing.T) *harness {
	t.Helper()
	h := startWith(t, map[string]string{"RH_TRUSTED_PROXIES": "127.0.0.1/32"})
	provSetup(t, h)
	return h
}

var provAddr atomic.Int32

// provSetup points the public URL and SSH address at the harness.
func provSetup(t *testing.T, h *harness) {
	t.Helper()
	var st struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &st)
	h.do("PATCH", "/api/v1/settings", map[string]any{"public_url": h.srv.URL, "ssh_public_host": "127.0.0.1",
		"ssh_public_port": h.app.Tunnel.Addr().(*net.TCPAddr).Port}, 200, nil, "If-Match", st.Data.ETag)
}

func createProv(t *testing.T, h *harness, body map[string]any) provCreated {
	t.Helper()
	var c provCreated
	h.do("POST", "/api/v1/provisioning-codes", body, 201, &c)
	return c
}

// provRedeem enrolls a fresh key with code; returns status, device ID and the signer.
func provRedeem(t *testing.T, h *harness, code, hostname, osName string) (int, string, ssh.Signer, map[string]any) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	sp, _ := ssh.NewPublicKey(pub)
	n := provAddr.Add(1)
	ip := "198.51." + strconv.Itoa(int(n/250)%250) + "." + strconv.Itoa(int(n%250)+1)
	st, body := h.call("POST", "/api/v1/enroll", map[string]any{"code": code, "public_key": string(ssh.MarshalAuthorizedKey(sp)),
		"hostname": hostname, "os": osName, "client_version": "4", "services": []map[string]any{{"kind": "ssh", "remote_port": 22}}},
		"X-Forwarded-For", ip)
	id := ""
	if d, ok := body["data"].(map[string]any); ok {
		id, _ = d["device_id"].(string)
	}
	return st, id, signer, body
}

// bringOnline logs the device's watchdog in (agent v1) and waits until it is online.
func bringOnline(t *testing.T, h *harness, devID string, signer ssh.Signer, osName string) {
	t.Helper()
	cl, err := ssh.Dial("tcp", h.app.Tunnel.Addr().String(), &ssh.ClientConfig{User: devID, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(h.app.Tunnel.HostKey()), Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Close() })
	sess, _ := cl.NewSession()
	sess.Stdin = strings.NewReader("")
	if err := sess.Start("agent v1 os=" + osName + " services=ssh:22"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300 && !h.app.Tunnel.Online(devID); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !h.app.Tunnel.Online(devID) {
		t.Fatalf("%s did not come online", devID)
	}
}

func scriptWithHeader(t *testing.T, h *harness, code, ua string) string {
	t.Helper()
	req, _ := http.NewRequest("GET", h.srv.URL+"/e", nil)
	req.Header.Set("User-Agent", ua)
	req.Header.Set("X-RemoteHound-Code", code)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b := make([]byte, 1<<20)
	n, _ := resp.Body.Read(b)
	for n < len(b) {
		m, err := resp.Body.Read(b[n:])
		n += m
		if err != nil {
			break
		}
	}
	return string(b[:n])
}

func TestProvisioningCodeEnrollsUpToItsLimit(t *testing.T) {
	h := startProv(t)
	g := newGroup(t, h, "Builds")
	c := createProv(t, h, map[string]any{"label": "AVD pool", "group_id": g, "os": "linux", "max_uses": 3, "ttl_days": 30, "task_cap": "catalog"})
	d := c.Data
	if !strings.HasPrefix(d.Code, "rhp_") || len(d.Code) != 36 || d.MaxUses != 3 || d.UsesLeft != 3 || d.State != "open" || d.TaskCap != "catalog" ||
		d.GroupID != g || d.CodeHint != d.Code[32:] {
		t.Fatalf("created: %+v", d)
	}
	if d.Command != "curl -fsSL "+h.srv.URL+"/e/"+d.Code+" | sudo sh -s -- --tasks=catalog" {
		t.Fatalf("command %q", d.Command)
	}
	if strings.Contains(d.CommandUnattended, d.Code) || !strings.Contains(d.CommandUnattended, "$RH_PROVISION_CODE") || !strings.Contains(d.CommandUnattended, h.srv.URL+"/e |") {
		t.Fatalf("unattended command %q", d.CommandUnattended)
	}
	// The list never carries the code.
	var list struct {
		Data []map[string]any `json:"data"`
	}
	h.do("GET", "/api/v1/provisioning-codes", nil, 200, &list)
	if len(list.Data) != 1 || list.Data[0]["code"] != nil || list.Data[0]["uses_left"].(float64) != 3 || list.Data[0]["command_unattended"] == "" {
		t.Fatalf("list: %v", list.Data)
	}

	// The sh script, by URL and by header, and the PowerShell one by URL carry the
	// code in their literal. The PowerShell one by header must not contain it
	// anywhere: Windows logs script text. It reads $env:RH_PROVISION_CODE.
	if s := getScript(t, h.srv.URL+"/e/"+d.Code, "curl/8.6.0"); !strings.Contains(s, "RH_CODE='"+d.Code+"'") {
		t.Fatalf("sh script by URL lacks the code: %.200s", s)
	}
	if s := scriptWithHeader(t, h, d.Code, "curl/8.6.0"); !strings.Contains(s, "RH_CODE='"+d.Code+"'") {
		t.Fatalf("sh script by header lacks the code: %.200s", s)
	}
	const psUA = "Mozilla/5.0 WindowsPowerShell/5.1"
	if s := getScript(t, h.srv.URL+"/e/"+d.Code, psUA); !strings.Contains(s, "$Code = '"+d.Code+"'") {
		t.Fatalf("ps1 script by URL lacks the code: %.200s", s)
	}
	if s := scriptWithHeader(t, h, d.Code, psUA); strings.Contains(s, strings.TrimPrefix(d.Code, "rhp_")) ||
		!strings.Contains(s, "$Code = ''") || !strings.Contains(s, "Get-RhCode $Code $env:RH_PROVISION_CODE") {
		t.Fatalf("ps1 script by header: contains the code, or does not read RH_PROVISION_CODE")
	}
	if s := scriptWithHeader(t, h, "rhp_"+strings.Repeat("a", 32), psUA); !strings.Contains(s, "not valid or has expired") {
		t.Fatalf("wrong code by header: %.200s", s)
	}
	if s := scriptWithHeader(t, h, "", "curl/8.6.0"); !strings.Contains(s, "not valid or has expired") {
		t.Fatalf("no header: %.200s", s)
	}

	var devs []string
	for i := 1; i <= 3; i++ {
		st, id, _, body := provRedeem(t, h, d.Code, "build-"+strconv.Itoa(i), "linux")
		if st != 201 || id == "" {
			t.Fatalf("enrollment %d: %d %v", i, st, body)
		}
		devs = append(devs, id)
	}
	st, _, _, body := provRedeem(t, h, d.Code, "build-4", "linux")
	if st != 410 || code(body) != "ENROLL_CODE_USED" {
		t.Fatalf("fourth enrollment: %d %v", st, body)
	}
	if s := getScript(t, h.srv.URL+"/e/"+d.Code, "curl/8.6.0"); !strings.Contains(s, "reached its limit") {
		t.Fatalf("used-up script: %.200s", s)
	}

	// Each device names the code and is capped at its task level.
	var dev struct {
		Data struct {
			Name               string `json:"name"`
			GroupID            string `json:"group_id"`
			ProvisioningCodeID string `json:"provisioning_code_id"`
			ProvisioningLabel  string `json:"provisioning_label"`
			TaskCap            string `json:"task_cap"`
		}
	}
	h.do("GET", "/api/v1/devices/"+devs[0], nil, 200, &dev)
	if dev.Data.ProvisioningCodeID != d.ID || dev.Data.ProvisioningLabel != "AVD pool" || dev.Data.TaskCap != "catalog" || dev.Data.GroupID != g || dev.Data.Name != "build-1" {
		t.Fatalf("device: %+v", dev.Data)
	}
	h.do("GET", "/api/v1/provisioning-codes", nil, 200, &list)
	if list.Data[0]["uses"].(float64) != 3 || list.Data[0]["state"] != "used_up" || list.Data[0]["last_device_id"] != devs[2] || list.Data[0]["last_used_at"] == nil {
		t.Fatalf("after use: %v", list.Data[0])
	}

	// Audited once each, with the code's ID and label, never the code.
	wantAudit(t, h, "provisioning.create", "provisioning:"+d.ID, 1)
	wantAudit(t, h, "enrollment.redeem", "device:"+devs[1], 1)
	dump := auditDump(t, h)
	if strings.Contains(dump, d.Code[4:]) {
		t.Fatal("the provisioning code reached the audit log")
	}
	if !strings.Contains(dump, `"provisioning_label":"AVD pool"`) {
		t.Fatal("enrollment.redeem lacks the provisioning label")
	}
}

func TestProvisioningCodeExpiredRevokedAndWrongOSAreRefused(t *testing.T) {
	h := startProv(t)
	c := createProv(t, h, map[string]any{"label": "Linux servers", "os": "linux"})
	if c.Data.MaxUses != 10 || c.Data.TaskCap != "off" {
		t.Fatalf("defaults: %+v", c.Data)
	}
	// Wrong OS: refused, no use taken.
	st, _, _, body := provRedeem(t, h, c.Data.Code, "win-1", "windows")
	if st != 400 || code(body) != "ENROLL_WRONG_OS" {
		t.Fatalf("wrong OS: %d %v", st, body)
	}
	// A device enrolled with an "off" code is capped off.
	st, id, _, body := provRedeem(t, h, c.Data.Code, "srv-1", "linux")
	if st != 201 {
		t.Fatalf("enroll: %d %v", st, body)
	}
	var dev struct {
		Data struct {
			TaskCap string `json:"task_cap"`
		}
	}
	h.do("GET", "/api/v1/devices/"+id, nil, 200, &dev)
	if dev.Data.TaskCap != "off" {
		t.Fatalf("task cap %q", dev.Data.TaskCap)
	}
	var list struct {
		Data []struct {
			Uses int `json:"uses"`
		} `json:"data"`
	}
	h.do("GET", "/api/v1/provisioning-codes", nil, 200, &list)
	if list.Data[0].Uses != 1 {
		t.Fatalf("uses %d (the wrong-OS attempt must not count)", list.Data[0].Uses)
	}
	if !strings.Contains(auditDump(t, h), `"reported_os":"windows"`) {
		t.Fatal("the wrong-OS refusal is not audited")
	}

	// Expired.
	_ = h.app.Store.Update(func(s *model.State) error {
		s.ProvisioningCodes[c.Data.ID].ExpiresAt = time.Now().Add(-time.Minute)
		return nil
	})
	if st, _, _, body := provRedeem(t, h, c.Data.Code, "srv-2", "linux"); st != 410 || code(body) != "ENROLL_CODE_EXPIRED" {
		t.Fatalf("expired: %d %v", st, body)
	}

	// Revoked: gone, and the code is then simply wrong.
	c2 := createProv(t, h, map[string]any{"label": "Revoke me", "os": "windows", "max_uses": 5})
	h.do("DELETE", "/api/v1/provisioning-codes/"+c2.Data.ID, nil, 204, nil)
	if st, _, _, body := provRedeem(t, h, c2.Data.Code, "win-2", "windows"); st != 404 || code(body) != "ENROLL_CODE_INVALID" {
		t.Fatalf("revoked: %d %v", st, body)
	}
	h.do("DELETE", "/api/v1/provisioning-codes/"+c2.Data.ID, nil, 404, nil)
	wantAudit(t, h, "provisioning.revoke", "provisioning:"+c2.Data.ID, 1)
	// The device keeps the label after its code is gone.
	h.do("DELETE", "/api/v1/provisioning-codes/"+c.Data.ID, nil, 204, nil)
	var after struct {
		Data struct {
			ProvisioningLabel string `json:"provisioning_label"`
		}
	}
	h.do("GET", "/api/v1/devices/"+id, nil, 200, &after)
	if after.Data.ProvisioningLabel != "Linux servers" {
		t.Fatalf("label after revoke: %q", after.Data.ProvisioningLabel)
	}
}

// Two machines racing for the last use: exactly one enrolls.
func TestProvisioningCodeLastUseRace(t *testing.T) {
	h := startProv(t)
	for round := 0; round < 3; round++ {
		c := createProv(t, h, map[string]any{"label": "Race " + strconv.Itoa(round), "os": "linux", "max_uses": 1})
		const n = 8
		var wg sync.WaitGroup
		statuses := make([]int, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				statuses[i], _, _, _ = provRedeem(t, h, c.Data.Code, "racer-"+strconv.Itoa(i), "linux")
			}(i)
		}
		wg.Wait()
		ok, used := 0, 0
		for _, s := range statuses {
			switch s {
			case 201:
				ok++
			case 410:
				used++
			}
		}
		if ok != 1 || used != n-1 {
			t.Fatalf("round %d: %d enrolled, %d refused as used: %v", round, ok, used, statuses)
		}
		n2 := 0
		h.app.Store.View(func(s *model.State) {
			for _, d := range s.Devices {
				if d.ProvisioningCodeID == c.Data.ID {
					n2++
				}
			}
			if s.ProvisioningCodes[c.Data.ID].Uses != 1 {
				t.Errorf("uses %d", s.ProvisioningCodes[c.Data.ID].Uses)
			}
		})
		if n2 != 1 {
			t.Fatalf("round %d: %d devices", round, n2)
		}
	}
}

// Replace deletes only the offline, active entry of the same machine in the
// same group that a provisioning code enrolled — never an online one, one a
// person enrolled, a disabled one, or another group's.
func TestProvisioningReplaceDeletesOnlyTheOfflineSameMachine(t *testing.T) {
	h := startProv(t)
	ga, gb := newGroup(t, h, "Pool A"), newGroup(t, h, "Pool B")
	ca := createProv(t, h, map[string]any{"label": "Pool A hosts", "group_id": ga, "os": "linux", "max_uses": 20, "replace": true})
	cb := createProv(t, h, map[string]any{"label": "Pool B hosts", "group_id": gb, "os": "linux", "max_uses": 5, "replace": true})

	_, old, _, _ := provRedeem(t, h, ca.Data.Code, "web-1", "linux")         // offline: replaced
	_, older, _, _ := provRedeem(t, h, ca.Data.Code, "WEB-1.local", "linux") // offline (replaced the first already)
	if h.app.Devices.Device(old) != nil {
		t.Fatal("the second enrollment did not replace the first")
	}
	_, online, signer, _ := provRedeem(t, h, ca.Data.Code, "web-2", "linux")
	// Rename its hostname to web-1 so it is the same machine, then bring it online.
	_ = h.app.Store.Update(func(s *model.State) error { s.Devices[online].Hostname = "web-1"; return nil })
	bringOnline(t, h, online, signer, "linux")
	_, other, _, _ := provRedeem(t, h, cb.Data.Code, "web-1", "linux") // group B: kept
	// Another live code in the same group: its device is kept (a leaked code
	// cannot delete what another code enrolled) until that code is revoked.
	cx := createProv(t, h, map[string]any{"label": "Pool A other", "group_id": ga, "os": "linux", "max_uses": 2})
	_, sibling, _, _ := provRedeem(t, h, cx.Data.Code, "web-1", "linux")
	var enr struct{ Data struct{ Code string } }
	h.do("POST", "/api/v1/enrollments", map[string]any{"group_id": ga}, 201, &enr)
	_, human, _, _ := provRedeem(t, h, enr.Data.Code, "web-1", "linux") // a person's one-time code: kept
	_, disabled, _, _ := provRedeem(t, h, ca.Data.Code, "web-3", "linux")
	_ = h.app.Store.Update(func(s *model.State) error {
		s.Devices[disabled].Hostname, s.Devices[disabled].Status = "web-1", model.DeviceDisabled
		return nil
	})
	for _, id := range []string{older, online, other, human, disabled} {
		if id == "" || h.app.Devices.Device(id) == nil {
			t.Fatalf("setup: device %q missing", id)
		}
	}

	st, nw, _, body := provRedeem(t, h, ca.Data.Code, "web-1", "linux")
	if st != 201 {
		t.Fatalf("rebuild: %d %v", st, body)
	}
	if h.app.Devices.Device(older) != nil {
		t.Fatal("the offline provisioned entry of the same machine was not replaced")
	}
	for name, id := range map[string]string{"online": online, "group B": other, "one-time code": human, "disabled": disabled, "other live code": sibling, "new": nw} {
		if h.app.Devices.Device(id) == nil {
			t.Errorf("the %s device was deleted", name)
		}
	}
	// Audited as a delete by the system with the reason, and named in the redeem record.
	var aud struct {
		Data []struct {
			Event    string         `json:"event"`
			Resource string         `json:"resource"`
			UserID   string         `json:"user_id"`
			Attrs    map[string]any `json:"attrs"`
		}
	}
	h.do("GET", "/api/v1/audit?page_size=500&event=device.delete", nil, 200, &aud)
	found := false
	for _, e := range aud.Data {
		if e.Resource == "device:"+older {
			found = e.UserID == "" && e.Attrs["by"] == "system" && e.Attrs["reason"] == "replaced by "+nw && e.Attrs["provisioning_code"] == ca.Data.ID
		}
	}
	if !found {
		t.Fatalf("no device.delete by the system for %s: %+v", older, aud.Data)
	}
	if !strings.Contains(auditDump(t, h), `"replaced":["`+older+`"]`) {
		t.Fatal("enrollment.redeem does not name the replaced device")
	}
	// Once the other code is revoked (a rotation), its entries are fair game.
	h.do("DELETE", "/api/v1/provisioning-codes/"+cx.Data.ID, nil, 204, nil)
	_, nw2, _, _ := provRedeem(t, h, ca.Data.Code, "web-1", "linux")
	if h.app.Devices.Device(sibling) != nil || h.app.Devices.Device(nw) != nil {
		t.Fatal("a rebuild did not replace the entries of a revoked code and of its own previous rebuild")
	}
	if h.app.Devices.Device(online) == nil || h.app.Devices.Device(human) == nil {
		t.Fatal("the online or person-enrolled device was deleted")
	}
	nw = nw2
	// Without replace nothing is deleted.
	cn := createProv(t, h, map[string]any{"label": "No replace", "group_id": ga, "os": "linux"})
	_, n2, _, _ := provRedeem(t, h, cn.Data.Code, "web-1", "linux")
	if h.app.Devices.Device(nw) == nil || h.app.Devices.Device(n2) == nil {
		t.Fatal("a code without replace deleted a device")
	}
}

func TestProvisioningCodesAreAdminOnlyAndValidated(t *testing.T) {
	h := startProv(t)
	g := newGroup(t, h, "Ops")
	c := createProv(t, h, map[string]any{"label": "Ops builds", "group_id": g, "os": "windows"})
	for _, role := range []string{model.RoleOperator, model.RoleViewer} {
		uid := storeUser(t, h, "usr_prov"+role+"0000001", role+"@example.com", role)
		_ = h.app.Store.Update(func(s *model.State) error { s.Users[uid].GroupIDs = []string{g}; return nil })
		u := h.as(uid)
		u.do("GET", "/api/v1/provisioning-codes", nil, 403, nil)
		u.do("POST", "/api/v1/provisioning-codes", map[string]any{"label": "Mine", "group_id": g, "os": "linux"}, 403, nil)
		u.do("DELETE", "/api/v1/provisioning-codes/"+c.Data.ID, nil, 403, nil)
	}
	n := 0
	h.app.Store.View(func(s *model.State) { n = len(s.ProvisioningCodes) })
	if n != 1 {
		t.Fatalf("%d codes after denied attempts", n)
	}
	resp, _ := http.Get(h.srv.URL + "/api/v1/provisioning-codes")
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous list: %d", resp.StatusCode)
	}
	for _, bad := range []map[string]any{
		{"label": "x", "os": "linux", "task_cap": "custom"}, // a reusable code can never ask for custom
		{"label": "x"},               // machine type required
		{"label": "x", "os": "any"},  // never "any"
		{"label": "", "os": "linux"}, // label required
		{"label": "x", "os": "linux", "max_uses": 101},
		{"label": "x", "os": "linux", "max_uses": 0},
		{"label": "x", "os": "linux", "ttl_days": 366},
		{"label": "x", "os": "linux", "group_id": "grp_nosuchgroup0001"},
		{"label": "<b>x</b>", "os": "linux"},
	} {
		st, body := h.call("POST", "/api/v1/provisioning-codes", bad)
		if st != 400 {
			t.Errorf("%v: %d %v", bad, st, body)
		}
	}
	wantAudit(t, h, "provisioning.create", "provisioning:"+c.Data.ID, 1)
	// The code works only through the script path: never as an ssh login name
	// (ids.ValidCode refuses it), so typed enrollment cannot use it.
	cl, err := ssh.Dial("tcp", h.app.Tunnel.Addr().String(), &ssh.ClientConfig{User: c.Data.Code, Auth: []ssh.AuthMethod{ssh.Password("")},
		HostKeyCallback: ssh.FixedHostKey(h.app.Tunnel.HostKey()), Timeout: 3 * time.Second})
	if err == nil {
		cl.Close()
		t.Fatal("an ssh login with a provisioning code as the user name was accepted")
	}
}

func TestProvisioningNeedsStepUp(t *testing.T) {
	h := startProv(t)
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada key")
	st, b := h.call("POST", "/api/v1/provisioning-codes", map[string]any{"label": "Gated", "os": "linux"})
	id, ch, action := stepUpChallenge(t, st, b)
	if action != "provisioning.create" {
		t.Fatalf("action %q", action)
	}
	n := 0
	h.app.Store.View(func(s *model.State) { n = len(s.ProvisioningCodes) })
	if n != 0 {
		t.Fatal("a code was made before step-up")
	}
	confirm(t, h, a, id, ch)
	c := createProv(t, h, map[string]any{"label": "Gated", "os": "linux"})
	h.app.API.StepUp.RevokeSession(sessionSID(t, h))
	if _, _, action := askStepUp(t, h, "DELETE", "/api/v1/provisioning-codes/"+c.Data.ID); action != "provisioning.revoke" {
		t.Fatalf("revoke action %q", action)
	}
	// An unknown ID answers 404 before any step-up.
	h.do("DELETE", "/api/v1/provisioning-codes/prv_nosuchcode00001", nil, 404, nil)
	if !h.app.Enroll.ProvisionExists(c.Data.ID) {
		t.Fatal("revoked without step-up")
	}
}
