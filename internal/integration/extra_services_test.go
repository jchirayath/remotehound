// @feature:devices
package integration

import (
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

// extraView is the part of a device's extra_services this file reads.
type extraView struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Identity   int    `json:"identity"`
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
	Local      bool   `json:"local"`
	State      string `json:"state"`
	Forwarded  bool   `json:"forwarded"`
}

func extras(t *testing.T, h *harness, devID string) []extraView {
	t.Helper()
	var v struct {
		Data struct {
			ExtraServices []extraView `json:"extra_services"`
		} `json:"data"`
	}
	h.do("GET", "/api/v1/devices/"+devID, nil, 200, &v)
	return v.Data.ExtraServices
}

// waitExtras polls until the device's extra services satisfy ok.
func waitExtras(t *testing.T, h *harness, devID string, ok func([]extraView) bool) []extraView {
	t.Helper()
	var es []extraView
	for i := 0; i < 300; i++ {
		if es = extras(t, h, devID); ok(es) {
			return es
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("extra services never matched: %+v", es)
	return nil
}

// serveDevice accepts forwarded connections on the device side and answers
// each with greeting.
func serveDevice(t *testing.T, ln net.Listener, greeting string) {
	t.Helper()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.WriteString(c, greeting); io.Copy(io.Discard, c); c.Close() }()
		}
	}()
}

// connectExtra asks the API for a connection and dials it as guacd would.
// It returns the first bytes read, or "" when the connection was refused.
func connectExtra(t *testing.T, h *harness, devID, svcID string) (int, map[string]any, string) {
	t.Helper()
	st, body := h.call("POST", "/api/v1/devices/"+devID+"/connect", map[string]any{"service": svcID})
	if st != 200 {
		return st, body, ""
	}
	ad := openBlob(t, h, body["data"].(map[string]any)["url"].(string))
	var params map[string]string
	for _, c := range ad.Connections {
		params = c.Parameters
	}
	g, err := net.Dial("tcp", net.JoinHostPort(params["hostname"], params["port"]))
	if err != nil {
		return st, body, ""
	}
	defer g.Close()
	g.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	n, _ := g.Read(buf)
	return st, body, string(buf[:n])
}

// ADR-0020 phase 1, CLIENT_PROTOCOL §14: a service root added on the device
// waits; its -R is answered but nothing listens; once approved it is bound on
// the live tunnel (no reconnect) and reachable; refused, its listener and
// connections close again.
func TestExtraServiceWaitsUntilApproved(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "nas-gw", "agent v2 os=linux ver=13 svc=10000:ssh:localhost:2222")
	es := waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })
	ex := es[0]
	if ex.State != "waiting" || ex.Forwarded || ex.Kind != "ssh" || ex.Identity != 10000 || ex.TargetHost != "localhost" || ex.TargetPort != 2222 ||
		!ex.Local || !strings.HasPrefix(ex.ID, "svc_") || ex.Name != "SSH on port 2222" {
		t.Fatalf("new extra service: %+v", ex)
	}
	wantAudit(t, h, "device.service_reported", "device:"+d.id, 1)

	// The device asks for the forward: answered with success, nothing bound.
	ln, err := d.client.Listen("tcp", "localhost:10000")
	if err != nil {
		t.Fatalf("a waiting service's -R must succeed: %v", err)
	}
	serveDevice(t, ln, "SSH-ON-THE-DEVICE")
	if _, ok := h.app.Tunnel.Forwarded(d.id)[10000]; ok {
		t.Fatal("a waiting service is bound")
	}
	if st, body, _ := connectExtra(t, h, d.id, ex.ID); st != 409 || code(body) != "SERVICE_NOT_APPROVED" {
		t.Fatalf("connect to a waiting service: %d %v", st, body)
	}

	// Approve (the target is the device itself: no passkey needed). The
	// tunnel stays up and the listener appears.
	h.do("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/approve", nil, 200, nil)
	wantAudit(t, h, "device.service_approve", "device:"+d.id, 1)
	waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 && es[0].State == "approved" && es[0].Forwarded })
	st, body, got := connectExtra(t, h, d.id, ex.ID)
	if st != 200 || got != "SSH-ON-THE-DEVICE" {
		t.Fatalf("connect to the approved service: %d %v %q", st, body, got)
	}
	if !h.app.Tunnel.Online(d.id) {
		t.Fatal("approving reconnected the device")
	}

	// Refuse: the listener goes and the service cannot be opened.
	h.do("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/refuse", nil, 200, nil)
	waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 && es[0].State == "refused" && !es[0].Forwarded })
	if _, ok := h.app.Tunnel.Forwarded(d.id)[10000]; ok {
		t.Fatal("a refused service is still bound")
	}
	if st, body, _ := connectExtra(t, h, d.id, ex.ID); st != 409 || code(body) != "SERVICE_NOT_APPROVED" {
		t.Fatalf("connect to a refused service: %d %v", st, body)
	}
}

// A target on the device's network needs a passkey confirmation to approve,
// whatever the step-up policy, made with a passkey at least 24 hours old.
// Refusing needs none.
func TestExtraServiceNetworkTargetNeedsSettledPasskey(t *testing.T) {
	h := start(t)
	setPolicy(t, h, "off", 200)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "nas-gw", "agent v2 os=linux ver=13 svc=10000:ssh:192.168.1.20:22,10001:vnc:nas.lan:5900")
	es := waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 2 })
	lan := es[0]
	if lan.Local || lan.Name != "SSH on 192.168.1.20:22" {
		t.Fatalf("%+v", lan)
	}
	approve := "/api/v1/devices/" + d.id + "/extra-services/" + lan.ID + "/approve"

	// No passkey at all: refused, even with the policy off.
	if st, body := h.call("POST", approve, nil); st != 403 || code(body) != "STEPUP_NO_PASSKEY" {
		t.Fatalf("no passkey: %d %v", st, body)
	}
	// A passkey added just now cannot do it yet.
	a := wt.New(wt.ES256)
	registerPasskey(t, h, a, "Ada's key")
	if st, body := h.call("POST", approve, nil); st != 403 || code(body) != "PASSKEY_TOO_NEW" {
		t.Fatalf("new passkey: %d %v", st, body)
	}
	// A day later it can, after confirming.
	h.app.API.StepUp.Now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	st, body := h.call("POST", approve, nil)
	chID, ch, action := stepUpChallenge(t, st, body)
	if action != "device.service_approve_network" {
		t.Fatalf("action %q", action)
	}
	if es := extras(t, h, d.id); es[0].State != "waiting" {
		t.Fatalf("approved before the passkey: %+v", es[0])
	}
	confirm(t, h, a, chID, ch)
	h.do("POST", approve, nil, 200, nil)
	if es := extras(t, h, d.id); es[0].State != "approved" {
		t.Fatalf("after the passkey: %+v", es[0])
	}
	// Refusing the other network target asks for nothing.
	h.app.API.StepUp.Now = func() time.Time { return time.Now().Add(48 * time.Hour) } // past the grant
	h.do("POST", "/api/v1/devices/"+d.id+"/extra-services/"+es[1].ID+"/refuse", nil, 200, nil)
}

// Denied paths: another group's operator gets 404 (before any passkey),
// a viewer of the group 403, an unknown service 404, and nothing changes.
func TestExtraServiceDeniedPaths(t *testing.T) {
	h := start(t)
	ops, other := newGroup(t, h, "Ops"), newGroup(t, h, "Other")
	d := enrollTaskDevice(t, h, ops, "nas-gw", "agent v2 os=linux ver=13 svc=10000:rdp:localhost:3390")
	ex := waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })[0]
	mk := func(email, role, group string) *harness {
		var u struct{ Data struct{ ID string } }
		h.do("POST", "/api/v1/users", map[string]any{"email": email, "role": role, "group_ids": []string{group}}, 201, &u)
		return h.as(u.Data.ID)
	}
	outsider := mk("out@example.com", "operator", other)
	viewer := mk("viewer@example.com", "viewer", ops)
	base := "/api/v1/devices/" + d.id + "/extra-services/"
	for _, c := range []struct {
		who    *harness
		method string
		path   string
		body   any
		status int
	}{
		{outsider, "POST", base + ex.ID + "/approve", nil, 404},
		{outsider, "POST", base + ex.ID + "/refuse", nil, 404},
		{outsider, "PUT", base + ex.ID, map[string]any{"name": "Mine now"}, 404},
		{viewer, "POST", base + ex.ID + "/approve", nil, 403},
		{viewer, "POST", base + ex.ID + "/refuse", nil, 403},
		{h, "POST", base + "svc_doesnotexist000/approve", nil, 404},
		{outsider, "POST", "/api/v1/devices/" + d.id + "/connect", map[string]any{"service": ex.ID}, 404},
	} {
		if st, body := c.who.call(c.method, c.path, c.body); st != c.status {
			t.Errorf("%s %s: %d %v, want %d", c.method, c.path, st, body, c.status)
		}
	}
	if es := extras(t, h, d.id); es[0].State != "waiting" || es[0].Name != ex.Name {
		t.Fatalf("a refused request changed the service: %+v", es[0])
	}
	if auditCountOutcome(h, "device.service_approve", "denied") == 0 {
		t.Fatal("refused approvals are not audited")
	}
}

// The device changes a target: a new waiting service with a new ID; the
// approved one's listener, settings and saved logins are gone. A device that
// stops reporting a service removes it.
func TestExtraServiceTargetChangeStartsOver(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "nas-gw", "agent v2 os=linux ver=13 svc=10000:rdp:192.168.1.20:3389")
	ex := waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })[0]
	// Approve straight in the store: the passkey path has its own test.
	approveInStore(t, h, d.id, ex.ID)
	h.do("PUT", "/api/v1/me/credentials/"+d.id+"/"+ex.ID, map[string]any{"username": "ada", "password": "pw"}, 200, nil)
	ln, err := d.client.Listen("tcp", "localhost:10000")
	if err != nil {
		t.Fatal(err)
	}
	serveDevice(t, ln, "FIRST")
	h.app.Tunnel.SyncExtra(t.Context(), d.id)
	waitExtras(t, h, d.id, func(es []extraView) bool { return es[0].Forwarded })

	// The device reconnects reporting another machine at the same identity.
	d.client.Close()
	d.connect(t, h, "agent v2 os=linux ver=13 svc=10000:rdp:192.168.1.21:3389")
	es := waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 && es[0].ID != ex.ID })
	if es[0].State != "waiting" || es[0].TargetHost != "192.168.1.21" || es[0].Forwarded {
		t.Fatalf("changed service: %+v", es[0])
	}
	var creds struct{ Data []map[string]any }
	h.do("GET", "/api/v1/me/credentials", nil, 200, &creds)
	if len(creds.Data) != 0 {
		t.Fatalf("the saved login for the old target survived: %+v", creds.Data)
	}
	wantAudit(t, h, "device.service_changed", "device:"+d.id, 1)

	// It stops reporting it: removed.
	d.client.Close()
	d.connect(t, h, "agent v2 os=linux ver=13 svc=none")
	waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 0 })
	wantAudit(t, h, "device.service_removed", "device:"+d.id, 1)

	// A line without svc= (an older client) changes nothing.
	d.client.Close()
	d.connect(t, h, "agent v2 os=linux ver=13 svc=10002:ssh:localhost:2222")
	waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })
	d.client.Close()
	d.connect(t, h, "agent v2 os=linux ver=12")
	time.Sleep(50 * time.Millisecond)
	if es := extras(t, h, d.id); len(es) != 1 {
		t.Fatalf("an older client's line changed extra services: %+v", es)
	}
}

// Only system-scope script devices: a typed device's -R for an extra identity is refused,
// and a script device gets at most 16 such forwards per connection.
func TestExtraServiceForwardLimits(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "nas-gw", "agent v2 os=linux ver=13 svc=none")
	for i := 0; i < 16; i++ {
		if _, err := d.client.Listen("tcp", "localhost:"+itoa(10000+i)); err != nil {
			t.Fatalf("forward %d: %v", i, err)
		}
	}
	if _, err := d.client.Listen("tcp", "localhost:10016"); err == nil {
		t.Fatal("a 17th extra forward was accepted")
	}
	if _, err := d.client.Listen("tcp", "localhost:9999"); err == nil {
		t.Fatal("an undeclared port outside the range was accepted")
	}
	if len(extras(t, h, d.id)) != 0 {
		t.Fatal("forwards alone created extra services")
	}
}

// A user-scope install (an ordinary account holds the key): its svc= report
// is ignored and its -R for an extra identity is refused, so nothing it
// offers looks like root's (THREAT_MODEL E9).
func TestExtraServiceUserScopeIgnored(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "laptop", "")
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Devices[d.id].InstallScope, st.Devices[d.id].InstallUser = "user", "ada"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	d.connect(t, h, "agent v2 os=linux ver=13 svc=10000:rdp:192.168.1.5:3389")
	if _, err := d.client.Listen("tcp", "localhost:10000"); err == nil {
		t.Fatal("a user-scope device's extra forward was accepted")
	}
	if es := extras(t, h, d.id); len(es) != 0 {
		t.Fatalf("a user-scope device's svc= created services: %+v", es)
	}
}

// Windows client 8 (ADR-0021 5e): an Administrator (system-wide) install
// reports svc= like root on macOS/Linux, and its -R for an identity is held
// until approved. A per-user Windows install is ignored, as on macOS/Linux,
// and certificate sign-in stays macOS/Linux only.
func TestExtraServiceWindows(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	sys := enrollTaskDevice(t, h, ops, "win-gw", "")
	usr := enrollTaskDevice(t, h, ops, "win-laptop", "")
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Devices[sys.id].OS = "windows"
		st.Devices[usr.id].OS, st.Devices[usr.id].InstallScope, st.Devices[usr.id].InstallUser = "windows", "user", "ada"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sys.connect(t, h, "agent v2 os=windows ver=8 host=WIN-GW tasks=off svc=10000:rdp:192.168.1.20:3389,10001:https:nas.lan:443:public")
	es := waitExtras(t, h, sys.id, func(es []extraView) bool { return len(es) == 2 })
	if es[0].Identity != 10000 || es[0].Kind != "rdp" || es[0].TargetHost != "192.168.1.20" || es[0].State != model.ServiceWaiting ||
		es[1].Identity != 10001 || es[1].Kind != "https" {
		t.Fatalf("windows extras: %+v", es)
	}
	if _, err := sys.client.Listen("tcp", "localhost:10000"); err != nil {
		t.Fatalf("a Windows system install's extra forward was refused: %v", err)
	}
	if deviceOf(t, h, sys.id).LoginSupported() {
		t.Fatal("certificate sign-in offered on Windows")
	}
	usr.connect(t, h, "agent v2 os=windows ver=8 svc=10000:rdp:192.168.1.5:3389")
	if _, err := usr.client.Listen("tcp", "localhost:10000"); err == nil {
		t.Fatal("a per-user Windows device's extra forward was accepted")
	}
	if es := extras(t, h, usr.id); len(es) != 0 {
		t.Fatalf("a per-user Windows device's svc= created services: %+v", es)
	}
}

// Refusing closes a connection that is open through the service, not only
// the listener; a Guacamole token minted before the refusal cannot reopen it.
func TestExtraServiceRefuseClosesOpenConnection(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "nas-gw", "agent v2 os=linux ver=13 svc=10000:ssh:localhost:2222")
	ex := waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })[0]
	ln, err := d.client.Listen("tcp", "localhost:10000")
	if err != nil {
		t.Fatal(err)
	}
	serveDevice(t, ln, "HELLO")
	h.do("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/approve", nil, 200, nil)
	waitExtras(t, h, d.id, func(es []extraView) bool { return es[0].Forwarded })

	_, body := h.call("POST", "/api/v1/devices/"+d.id+"/connect", map[string]any{"service": ex.ID})
	ad := openBlob(t, h, body["data"].(map[string]any)["url"].(string))
	var params map[string]string
	for _, c := range ad.Connections {
		params = c.Parameters
	}
	g, err := net.Dial("tcp", net.JoinHostPort(params["hostname"], params["port"]))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	g.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	if n, _ := g.Read(buf); string(buf[:n]) != "HELLO" {
		t.Fatalf("open connection: %q", buf[:n])
	}

	h.do("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/refuse", nil, 200, nil)
	g.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadAll(g); err != nil {
		t.Fatalf("the open connection was not closed by the refusal: %v", err)
	}
	if h.app.Devices.AdmitSession(d.id, ex.ID) {
		t.Fatal("the session gate admits a refused service")
	}
}

// Ports 10000–10999 are kept for added services: a first SSH/RDP/VNC service
// cannot be set to one, so a saved login never reaches an added service's
// target through a shared listener.
func TestExtraIdentityRangeReservedForPrimaryServices(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "nas-gw", "agent v2 os=linux ver=13 services=vnc:10000 svc=none")
	if st, body := h.call("PUT", "/api/v1/devices/"+d.id+"/services/rdp", map[string]any{"remote_port": 10001}); st != 400 {
		t.Fatalf("a primary service on 10001: %d %v", st, body)
	}
	var v struct {
		Data struct {
			Services []struct {
				Kind string `json:"kind"`
			} `json:"services"`
		} `json:"data"`
	}
	h.do("GET", "/api/v1/devices/"+d.id, nil, 200, &v)
	for _, s := range v.Data.Services {
		if s.Kind == "vnc" {
			t.Fatal("services=vnc:10000 added a primary service in the reserved range")
		}
	}
}

// A first VNC service set to port 10000 before ADR-0020 stays the VNC
// service: a report of the same identity is ignored, and approving another
// added service (SyncExtra) leaves its listener alone.
func TestExtraServiceLegacyPrimaryInRange(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "nas-gw", "")
	if err := h.app.Store.Update(func(st *model.State) error {
		dev := st.Devices[d.id]
		dev.Services = append(dev.Services, model.Service{Kind: model.ServiceVNC, RemotePort: 10000})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	d.connect(t, h, "agent v2 os=linux ver=13 svc=10000:rdp:192.168.1.5:3389,10001:ssh:localhost:2222")
	es := waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })
	if es[0].Identity != 10001 {
		t.Fatalf("the report for the VNC service's port became an added service: %+v", es)
	}
	for _, p := range []int{10000, 10001} {
		ln, err := d.client.Listen("tcp", "localhost:"+itoa(p))
		if err != nil {
			t.Fatalf("forward %d: %v", p, err)
		}
		serveDevice(t, ln, "HI")
	}
	if _, ok := h.app.Tunnel.Forwarded(d.id)[10000]; !ok {
		t.Fatal("the VNC service on 10000 is not bound")
	}
	h.do("POST", "/api/v1/devices/"+d.id+"/extra-services/"+es[0].ID+"/approve", nil, 200, nil)
	waitExtras(t, h, d.id, func(es []extraView) bool { return es[0].Forwarded })
	if _, ok := h.app.Tunnel.Forwarded(d.id)[10000]; !ok {
		t.Fatal("approving another service unbound the VNC service on 10000")
	}
}

// A reconnecting device asks for its forwards before its agent line. If root
// changed an approved service's target while it was offline, the old
// approval must not bind the new target in between: nothing extra binds
// until this connection's svc= report has been applied.
func TestExtraServiceHeldUntilReportOnReconnect(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "nas-gw", "agent v2 os=linux ver=13 svc=10000:rdp:192.168.1.20:3389")
	ex := waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })[0]
	approveInStore(t, h, d.id, ex.ID)
	d.client.Close()
	for i := 0; i < 200 && h.app.Tunnel.Online(d.id); i++ {
		time.Sleep(10 * time.Millisecond)
	}

	cl, err := sshDial(h, d.id, d.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if _, err := cl.Listen("tcp", "localhost:10000"); err != nil {
		t.Fatalf("-R before the agent line: %v", err)
	}
	if _, ok := h.app.Tunnel.Forwarded(d.id)[10000]; ok {
		t.Fatal("an approved service was bound before this connection's svc= report")
	}
	sess, _ := cl.NewSession()
	sess.Stdin = strings.NewReader("")
	out, _ := sess.StdoutPipe()
	if err := sess.Start("agent v2 os=linux ver=13 svc=10000:rdp:192.168.1.21:3389 services=ssh:22"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	out.Read(buf)
	es := waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 && es[0].ID != ex.ID })
	if es[0].State != "waiting" || es[0].Forwarded {
		t.Fatalf("after the changed report: %+v", es[0])
	}
	if _, ok := h.app.Tunnel.Forwarded(d.id)[10000]; ok {
		t.Fatal("the changed service is bound")
	}

	// The same report unchanged on the next connection binds once it is read.
	approveInStore(t, h, d.id, es[0].ID)
	h.app.Tunnel.SyncExtra(t.Context(), d.id)
	waitExtras(t, h, d.id, func(es []extraView) bool { return es[0].Forwarded })
}

func itoa(n int) string { return strconv.Itoa(n) }

// approveInStore marks an extra service approved without the API (tests that
// are about something else).
func approveInStore(t *testing.T, h *harness, devID, svcID string) {
	t.Helper()
	if err := h.app.Store.Update(func(st *model.State) error {
		st.Devices[devID].ExtraService(svcID).State = model.ServiceApproved
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
