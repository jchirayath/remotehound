// @feature:devices
package integration

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/model"
)

const webDomain = "rh-services.test"

// webExtra is the part of an added service's view the web tests read.
type webExtra struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	State  string `json:"state"`
	WebURL string `json:"web_url"`
}

func webExtras(t *testing.T, h *harness, devID string) []webExtra {
	t.Helper()
	var v struct {
		Data struct {
			ExtraServices []webExtra `json:"extra_services"`
		} `json:"data"`
	}
	h.do("GET", "/api/v1/devices/"+devID, nil, 200, &v)
	return v.Data.ExtraServices
}

// webDevice enrolls a device that reports an http service at localhost:8123,
// approves it and serves it on the device side: a small web app that echoes
// what it was sent.
func webDevice(t *testing.T, h *harness) (*taskDevice, webExtra) {
	t.Helper()
	return webDeviceWith(t, h, "agent v2 os=linux ver=14 svc=10000:http:localhost:8123")
}

// webDeviceWith is webDevice with the device's own agent line.
func webDeviceWith(t *testing.T, h *harness, line string) (*taskDevice, webExtra) {
	t.Helper()
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "home", line)
	waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })
	ex := webExtras(t, h, d.id)[0]
	if ex.Kind != "http" || ex.State != "waiting" || !strings.HasPrefix(ex.WebURL, "https://") || !strings.HasSuffix(ex.WebURL, "."+webDomain) {
		t.Fatalf("web service: %+v", ex)
	}
	serveWebPage(t, d)
	// Waiting: the proxy's way in refuses it like a listener would.
	if c, err := h.app.Tunnel.DialService(t.Context(), d.id, ex.ID, "127.0.0.1"); err == nil {
		c.Close()
		t.Fatal("DialService reached a waiting service")
	}
	if c, err := h.app.Tunnel.DialService(t.Context(), d.id, "ssh", "127.0.0.1"); err == nil {
		c.Close()
		t.Fatal("DialService reached an unbound primary service")
	}
	h.do("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/approve", nil, 200, nil)
	waitExtras(t, h, d.id, func(es []extraView) bool { return es[0].Forwarded })
	return d, ex
}

// browser is a client for the service host: no cookie jar, no redirects.
type browser struct {
	t      *testing.T
	h      *harness
	host   string
	cookie string
	open   string // the one-time cookie between the first hop and the way back
}

func (b *browser) get(path string) (int, http.Header, string) {
	b.t.Helper()
	req, _ := http.NewRequest("GET", b.h.srv.URL+path, nil)
	req.Host = b.host
	var cks []string
	for _, c := range []string{b.cookie, b.open} {
		if c != "" {
			cks = append(cks, c)
		}
	}
	if len(cks) > 0 {
		req.Header.Set("Cookie", strings.Join(cks, "; "))
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	for _, ck := range res.Cookies() {
		switch {
		case ck.Name == "rh_svc":
			b.cookie = ck.Name + "=" + ck.Value
		case strings.HasPrefix(ck.Name, "rh_svc_open_") && ck.MaxAge > 0:
			b.open = ck.Name + "=" + ck.Value
		case strings.HasPrefix(ck.Name, "rh_svc_open_"):
			b.open = ""
		}
	}
	return res.StatusCode, res.Header, string(body)
}

// confirm is the console's hop (ADR-0021 5a): h's own console session
// answers the page host's redirect; it returns where the console sends the
// browser next (or "" with the status when it refuses).
func confirmHop(t *testing.T, h *harness, location string) (int, string) {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil || u.Path != "/api/v1/web/confirm" {
		t.Fatalf("redeem went to %q", location)
	}
	req, _ := http.NewRequest("GET", h.srv.URL+u.RequestURI(), nil)
	c := *h.client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode, res.Header.Get("Location")
}

// open asks the console for a link and follows it on the service host.
func open(t *testing.T, h *harness, devID, svcID string) *browser {
	t.Helper()
	var o struct {
		Data struct {
			URL string `json:"url"`
		} `json:"data"`
	}
	h.do("POST", "/api/v1/devices/"+devID+"/extra-services/"+svcID+"/open", nil, 200, &o)
	u, err := url.Parse(o.Data.URL)
	if err != nil || !strings.HasSuffix(u.Host, "."+webDomain) || u.Query().Get("token") == "" {
		t.Fatalf("link %q", o.Data.URL)
	}
	b := &browser{t: t, h: h, host: u.Host}
	st, hdr, _ := b.get(u.RequestURI())
	if st != 303 || b.open == "" {
		t.Fatalf("redeem: %d %v", st, hdr)
	}
	st, back := confirmHop(t, h, hdr.Get("Location"))
	bu, err := url.Parse(back)
	if st != 303 || err != nil || bu.Host != u.Host || bu.Path != "/__remotehound/back" {
		t.Fatalf("confirm: %d %q", st, back)
	}
	if st, hdr, _ := b.get(bu.RequestURI()); st != 303 || hdr.Get("Location") != "/" || b.cookie == "" || b.open != "" {
		t.Fatalf("back: %d %v", st, hdr)
	}
	return b
}

// ADR-0020 §2: an approved http service on the device is opened from the
// console on its own host, through the tunnel, as one session of the person
// who opened it; nothing of RemoteHound's reaches the device.
func TestWebServiceOpensOnItsOwnHost(t *testing.T) {
	h := startWith(t, map[string]string{"RH_SERVICE_DOMAIN": webDomain})
	d, ex := webDevice(t, h)
	b := open(t, h, d.id, ex.ID)
	st, hdr, body := b.get("/admin")
	if st != 200 || !strings.Contains(body, "DEVICE-PAGE host=localhost:8123 cookie= path=/admin") {
		t.Fatalf("page: %d %q", st, body)
	}
	if hdr.Get("Strict-Transport-Security") != "" || len(hdr.Values("Set-Cookie")) != 0 || hdr.Get("X-Robots-Tag") == "" {
		t.Fatalf("response headers: %v", hdr)
	}
	// The console's own routes are not served on the service host.
	if st, _, body := b.get("/api/v1/me"); st != 200 || !strings.Contains(body, "DEVICE-PAGE") {
		t.Fatalf("/api on the service host: %d %q", st, body)
	}
	wantAudit(t, h, "session.open", "device:"+d.id, 1)
	// One session, attributed to the person.
	var sessions struct {
		Data []struct {
			ID, UserID, Service string
			EndedAt             *time.Time `json:"ended_at"`
		} `json:"data"`
	}
	h.do("GET", "/api/v1/sessions?device_id="+d.id, nil, 200, &sessions)
	if len(sessions.Data) != 1 || sessions.Data[0].Service != ex.ID || sessions.Data[0].EndedAt != nil {
		t.Fatalf("sessions: %+v", sessions.Data)
	}
	// A web page is not shared (nothing to join).
	if st, body := h.call("POST", "/api/v1/sessions/"+sessions.Data[0].ID+"/shares", map[string]any{"user_id": "usr_x", "mode": "view"}); st != 409 {
		t.Fatalf("share a web page: %d %v", st, body)
	}
	// End in the console ends the sign-in.
	h.do("POST", "/api/v1/sessions/"+sessions.Data[0].ID+"/terminate", nil, 202, nil)
	if st, _, body := b.get("/"); st != 403 || strings.Contains(body, "DEVICE-PAGE") {
		t.Fatalf("after End: %d %q", st, body)
	}
	// Refusing the service ends the next sign-in at once.
	b = open(t, h, d.id, ex.ID)
	h.do("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/refuse", nil, 200, nil)
	if st, _, body := b.get("/"); st == 200 || strings.Contains(body, "DEVICE-PAGE") {
		t.Fatalf("after refuse: %d %q", st, body)
	}
}

// Sign out ends web-page sign-ins; the link is one-time; a stolen cookie is
// worthless on another service's host.
func TestWebServiceSignOutAndLinks(t *testing.T) {
	h := startWith(t, map[string]string{"RH_SERVICE_DOMAIN": webDomain})
	d, ex := webDevice(t, h)
	var o struct {
		Data struct {
			URL string `json:"url"`
		} `json:"data"`
	}
	h.do("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/open", nil, 200, &o)
	u, _ := url.Parse(o.Data.URL)
	b := &browser{t: t, h: h, host: u.Host}
	if st, _, _ := b.get(u.RequestURI()); st != 303 {
		t.Fatal("first use")
	}
	other := &browser{t: t, h: h, host: u.Host}
	if st, _, _ := other.get(u.RequestURI()); st != 403 || other.cookie != "" {
		t.Fatalf("second use: %d", st)
	}
	elsewhere := &browser{t: t, h: h, host: "zzzzzzzzzz." + webDomain, cookie: b.cookie}
	if st, _, body := elsewhere.get("/"); st != 404 || strings.Contains(body, "DEVICE-PAGE") {
		t.Fatalf("cookie on another host: %d", st)
	}
	if auditCountOutcome(h, "session.web_denied", "denied") == 0 {
		t.Fatal("refused link not audited")
	}
	h.do("POST", "/auth/logout", nil, 204, nil)
	if st, _, body := b.get("/"); st != 403 || strings.Contains(body, "DEVICE-PAGE") {
		t.Fatalf("after sign out: %d", st)
	}
}

// Denied paths: other groups get 404, viewers 403 (no device.connect),
// SSH services are not opened and web services are not connected, and a
// server without a service domain neither opens nor approves web pages.
func TestWebServiceDeniedPaths(t *testing.T) {
	h := startWith(t, map[string]string{"RH_SERVICE_DOMAIN": webDomain})
	d, ex := webDevice(t, h)
	other := newGroup(t, h, "Other")
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "out@example.com", "role": "operator", "group_ids": []string{other}}, 201, &u)
	outsider := h.as(u.Data.ID)
	base := "/api/v1/devices/" + d.id + "/extra-services/" + ex.ID
	if st, _ := outsider.call("POST", base+"/open", nil); st != 404 {
		t.Fatalf("outsider open: %d", st)
	}
	if st, _ := outsider.call("PUT", base+"/certificate", map[string]any{"fingerprint": ""}); st != 404 {
		t.Fatalf("outsider pin: %d", st)
	}
	var grp struct{ Data []struct{ ID, Name string } }
	h.do("GET", "/api/v1/groups", nil, 200, &grp)
	ops := ""
	for _, g := range grp.Data {
		if g.Name == "Ops" {
			ops = g.ID
		}
	}
	mk := func(email, role string) *harness {
		var u struct{ Data struct{ ID string } }
		h.do("POST", "/api/v1/users", map[string]any{"email": email, "role": role, "group_ids": []string{ops}}, 201, &u)
		return h.as(u.Data.ID)
	}
	viewer, operator := mk("viewer@example.com", "viewer"), mk("op@example.com", "operator")
	if st, _ := viewer.call("POST", base+"/open", nil); st != 403 {
		t.Fatalf("a viewer (no device.connect) opened: %d", st)
	}
	if st, body := operator.call("POST", base+"/open", nil); st != 200 {
		t.Fatalf("an operator opens: %d %v", st, body)
	}
	for _, who := range []*harness{viewer, operator} {
		if st, _ := who.call("PUT", base+"/certificate", map[string]any{"fingerprint": ""}); st != 403 {
			t.Fatalf("non-admin pin: %d", st)
		}
	}
	if st, body := h.call("POST", "/api/v1/devices/"+d.id+"/connect", map[string]any{"service": ex.ID}); st != 409 {
		t.Fatalf("connect to a web page: %d %v", st, body)
	}
	if st, body := h.call("PUT", "/api/v1/me/credentials/"+d.id+"/"+ex.ID, map[string]any{"username": "a", "password": "pw"}); st != 400 {
		t.Fatalf("saved login for a web page: %d %v", st, body)
	}
	if st, body := h.call("PUT", base+"/certificate", map[string]any{"fingerprint": strings.Repeat("ab", 32)}); st != 409 {
		t.Fatalf("pin on http: %d %v", st, body)
	}
	if st, body := h.call("PUT", base, map[string]any{"username": "admin"}); st != 400 {
		t.Fatalf("shared login on a web page: %d %v", st, body)
	}
	// Caddy's on-demand TLS question: only for a live web host, only from
	// a direct trusted peer (the test client is on loopback).
	ask := func(domain string, hdr ...string) int {
		req, _ := http.NewRequest("GET", h.srv.URL+"/internal/tls-ask?domain="+url.QueryEscape(domain), nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	host := strings.TrimPrefix(ex.WebURL, "https://")
	if ask(host) != 200 || ask("zzzzzzzzzz."+webDomain) != 404 || ask("rh.example.com") != 404 || ask(host, "X-Forwarded-For", "1.2.3.4") != 404 {
		t.Fatal("tls-ask")
	}
	// At risk (ADR-0015): no new link, and an open sign-in ends at its next
	// request.
	b := open(t, h, d.id, ex.ID)
	if err := h.app.Store.Update(func(st *model.State) error {
		st.DevicePosture[d.id] = &model.DevicePosture{State: model.PostureAtRisk}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st, body := h.call("POST", base+"/open", nil); st != 409 || code(body) != "DEVICE_AT_RISK" {
		t.Fatalf("open at risk: %d %v", st, body)
	}
	if st, _, body := b.get("/"); st != 403 || strings.Contains(body, "DEVICE-PAGE") {
		t.Fatalf("sign-in at risk: %d", st)
	}
}

func TestWebServiceOffWithoutDomain(t *testing.T) {
	h := start(t)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "home", "agent v2 os=linux ver=14 svc=10000:http:localhost:8123")
	waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })
	ex := webExtras(t, h, d.id)[0]
	if ex.WebURL != "" {
		t.Fatalf("web URL without a domain: %+v", ex)
	}
	if st, body := h.call("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/approve", nil); st != 409 || code(body) != "WEB_PAGES_OFF" {
		t.Fatalf("approve: %d %v", st, body)
	}
	if st, body := h.call("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/open", nil); st != 409 || code(body) != "WEB_PAGES_OFF" {
		t.Fatalf("open: %d %v", st, body)
	}
	// The service domain's hosts are not special on such a server.
	req, _ := http.NewRequest("GET", h.srv.URL+"/internal/tls-ask?domain=x."+webDomain, nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode == 200 {
		t.Fatal("tls-ask answered without a service domain")
	}
}

// serveWebPage serves the device side of identity 10000 on d's tunnel: a
// small web app that echoes what it was sent.
func serveWebPage(t *testing.T, d *taskDevice) {
	t.Helper()
	ln, err := d.client.Listen("tcp", "localhost:10000")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		w.Header().Add("Set-Cookie", "wide=1; Domain="+webDomain)
		io.WriteString(w, "DEVICE-PAGE host="+r.Host+" cookie="+r.Header.Get("Cookie")+" path="+r.URL.Path)
	}), ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln) //nolint:errcheck // ends with the test's tunnel
	t.Cleanup(func() { srv.Close() })
}

// ADR-0021 5a: a link Open made for one person signs in nobody else, even
// someone who may open the same page, and not a browser without a console
// sign-in (THREAT_MODEL E10, login CSRF).
func TestWebServiceLinkBoundToItsOwner(t *testing.T) {
	h := startWith(t, map[string]string{"RH_SERVICE_DOMAIN": webDomain})
	d, ex := webDevice(t, h)
	var o struct {
		Data struct {
			URL string `json:"url"`
		} `json:"data"`
	}
	mint := func() *url.URL {
		h.do("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/open", nil, 200, &o)
		u, _ := url.Parse(o.Data.URL)
		return u
	}
	other := h.as(newUser(t, h, "bo@example.com", model.RoleAdmin))
	anon := &harness{t: t, srv: h.srv, client: &http.Client{}}
	for name, who := range map[string]*harness{"another admin": other, "not signed in": anon} {
		u := mint()
		b := &browser{t: t, h: who, host: u.Host}
		st, hdr, _ := b.get(u.RequestURI())
		if st != 303 {
			t.Fatalf("%s: redeem %d", name, st)
		}
		if st, back := confirmHop(t, who, hdr.Get("Location")); st != 403 || back != "" {
			t.Fatalf("%s: the console sent them back (%d %q)", name, st, back)
		}
		if st, _, body := b.get("/"); st == 200 || strings.Contains(body, "DEVICE-PAGE") {
			t.Fatalf("%s: signed in", name)
		}
	}
	wantAudit(t, h, "session.web_denied", "", 2)
	// The owner's own way back, sent to another browser: refused there.
	u := mint()
	b := &browser{t: t, h: h, host: u.Host}
	_, hdr, _ := b.get(u.RequestURI())
	_, back := confirmHop(t, h, hdr.Get("Location"))
	bu, _ := url.Parse(back)
	thief := &browser{t: t, h: other, host: u.Host}
	if st, _, _ := thief.get(bu.RequestURI()); st != 403 || thief.cookie != "" {
		t.Fatalf("a forwarded way back signed in: %d", st)
	}
}
