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
	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

const publicLine = "agent v2 os=linux ver=15 svc=10000:http:localhost:8123:public"

func setPublicLinks(t *testing.T, h *harness, a *wt.Authenticator, on bool) {
	t.Helper()
	var cur struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &cur)
	st, b := h.call("PATCH", "/api/v1/settings", map[string]any{"public_links": on}, "If-Match", cur.Data.ETag)
	if st == 403 && code(b) == "STEPUP_REQUIRED" {
		chID, ch, _ := stepUpChallenge(t, st, b)
		confirm(t, h, a, chID, ch)
		h.do("GET", "/api/v1/settings", nil, 200, &cur)
		st, b = h.call("PATCH", "/api/v1/settings", map[string]any{"public_links": on}, "If-Match", cur.Data.ETag)
	}
	if st != 200 {
		t.Fatalf("public_links=%v: %d %v", on, st, b)
	}
}

type publicLinkView struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	Host      string `json:"host"`
	Live      bool   `json:"live"`
	EndReason string `json:"end_reason"`
}

func publicLinks(t *testing.T, h *harness, devID string) []publicLinkView {
	t.Helper()
	var v struct{ Data []publicLinkView }
	h.do("GET", "/api/v1/devices/"+devID+"/public-links", nil, 200, &v)
	return v.Data
}

func makeLink(t *testing.T, h *harness, a *wt.Authenticator, devID, svcID string, hours int) publicLinkView {
	t.Helper()
	b := confirmed(t, h, a, "POST", "/api/v1/devices/"+devID+"/extra-services/"+svcID+"/public-links", map[string]any{"hours": hours},
		"device.public_link_create", 201)
	d, _ := b["data"].(map[string]any)
	v := publicLinkView{ID: str(d["id"]), URL: str(d["url"]), Host: str(d["host"]), Live: d["live"] == true}
	u, err := url.Parse(v.URL)
	if err != nil || u.Host != v.Host || !strings.HasSuffix(u.Host, "."+webDomain) || len(strings.TrimSuffix(u.Host, "."+webDomain)) != 12 ||
		u.Query().Get("k") == "" || !v.Live {
		t.Fatalf("link %+v", v)
	}
	return v
}

func str(v any) string { s, _ := v.(string); return s }

// visitor is a browser with no account: no session cookie, no redirects.
type visitor struct {
	t      *testing.T
	h      *harness
	host   string
	cookie string
}

func (v *visitor) req(method, target string, body io.Reader, hdr ...string) (int, http.Header, string) {
	v.t.Helper()
	req, _ := http.NewRequest(method, v.h.srv.URL+target, body)
	req.Host = v.host
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	if v.cookie != "" {
		req.Header.Set("Cookie", v.cookie)
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		v.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	for _, ck := range res.Cookies() {
		if strings.HasSuffix(ck.Name, "rh_pub") {
			v.cookie = ck.Name + "=" + ck.Value
		}
	}
	return res.StatusCode, res.Header, string(b)
}

// follow opens a share link like a browser: the banner, then Continue.
func follow(t *testing.T, h *harness, link string) *visitor {
	t.Helper()
	u, _ := url.Parse(link)
	v := &visitor{t: t, h: h, host: u.Host}
	st, hdr, body := v.req("GET", u.RequestURI(), nil)
	if st != 200 || !strings.Contains(body, "You are opening a service shared from") || strings.Contains(body, "DEVICE-PAGE") ||
		strings.Contains(body, "home") || hdr.Get("X-Robots-Tag") == "" {
		t.Fatalf("banner: %d %q", st, body)
	}
	form := url.Values{"k": {u.Query().Get("k")}}.Encode()
	st, hdr, _ = v.req("POST", "/__remotehound/continue", strings.NewReader(form), "Content-Type", "application/x-www-form-urlencoded",
		"Origin", "http://"+u.Host)
	if st != 303 || hdr.Get("Location") != "/" || v.cookie == "" {
		t.Fatalf("continue: %d %v", st, hdr)
	}
	return v
}

func linkFails(t *testing.T, v *visitor, what string) {
	t.Helper()
	if st, _, body := v.req("GET", "/page", nil); st != 404 || strings.Contains(body, "DEVICE-PAGE") {
		t.Fatalf("%s: %d %q", what, st, body)
	}
}

// ADR-0020 §5: an admin turns public links on, root on the device allows
// them for the service, and a person with device.update shares it; anyone
// with the link then opens the page, until it is revoked.
func TestPublicLinkSharesAWebPage(t *testing.T) {
	h := startWith(t, map[string]string{"RH_SERVICE_DOMAIN": webDomain})
	a := wt.New(wt.ES256)
	setPolicy(t, h, "off", 200)
	settledPasskey(t, h, a, "Ada's key")
	d, ex := webDeviceWith(t, h, publicLine)
	base := "/api/v1/devices/" + d.id + "/extra-services/" + ex.ID + "/public-links"
	var view struct {
		Data struct {
			ExtraServices []struct{ Public bool } `json:"extra_services"`
		}
	}
	h.do("GET", "/api/v1/devices/"+d.id, nil, 200, &view)
	if !view.Data.ExtraServices[0].Public {
		t.Fatal("the device's consent is not shown")
	}
	if st, b := h.call("POST", base, map[string]any{"hours": 2}); st != 409 || code(b) != "PUBLIC_LINKS_OFF" {
		t.Fatalf("with public links off: %d %v", st, b)
	}
	setPublicLinks(t, h, a, true)
	if st, b := h.call("POST", base, map[string]any{"hours": 169}); st != 400 {
		t.Fatalf("169 hours: %d %v", st, b)
	}
	link := makeLink(t, h, a, d.id, ex.ID, 2)
	// One confirmation makes one link.
	if st, b := h.call("POST", base, map[string]any{"hours": 2}); st != 403 || code(b) != "STEPUP_REQUIRED" {
		t.Fatalf("a second link on the same confirmation: %d %v", st, b)
	}
	wantAudit(t, h, "service.public_create", "device:"+d.id, 1)

	v := follow(t, h, link.URL)
	st, hdr, body := v.req("GET", "/page", nil)
	if st != 200 || !strings.Contains(body, "DEVICE-PAGE host=localhost:8123 cookie= path=/page") {
		t.Fatalf("page: %d %q", st, body)
	}
	if hdr.Get("X-Robots-Tag") != "noindex, nofollow" || len(hdr.Values("Set-Cookie")) != 0 || hdr.Get("Strict-Transport-Security") != "" {
		t.Fatalf("headers: %v", hdr)
	}
	// The console is not reachable on the link's host, and a link host is
	// not a signed-in web page's host.
	if st, _, body := v.req("GET", "/api/v1/me", nil); st != 200 || !strings.Contains(body, "DEVICE-PAGE") {
		t.Fatalf("/api on the link host: %d %q", st, body)
	}
	// The list never shows the key again.
	ls := publicLinks(t, h, d.id)
	if len(ls) != 1 || !ls[0].Live || ls[0].URL != "" || ls[0].Host != link.Host {
		t.Fatalf("list: %+v", ls)
	}
	// Caddy may get a certificate for a live link's host only.
	ask := func(domain string) int {
		res, err := http.Get(h.srv.URL + "/internal/tls-ask?domain=" + url.QueryEscape(domain))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if ask(link.Host) != 200 || ask("zzzzzzzzzzzz."+webDomain) != 404 {
		t.Fatal("tls-ask for a link host")
	}

	h.do("DELETE", "/api/v1/devices/"+d.id+"/public-links/"+link.ID, nil, 200, nil)
	linkFails(t, v, "after revoke")
	if ask(link.Host) != 404 {
		t.Fatal("tls-ask for a revoked link")
	}
	wantAudit(t, h, "service.public_revoke", "device:"+d.id, 1)
	if ls := publicLinks(t, h, d.id); len(ls) != 1 || ls[0].Live || ls[0].EndReason != "revoked" {
		t.Fatalf("after revoke: %+v", ls)
	}
}

// Every party can take its agreement back, and the link stops at its next
// request: the device withdraws consent, an admin turns sharing off, the
// creator loses access, the device is at risk.
func TestPublicLinkEndsWhenAnyoneWithdraws(t *testing.T) {
	h := startWith(t, map[string]string{"RH_SERVICE_DOMAIN": webDomain})
	a := wt.New(wt.ES256)
	setPolicy(t, h, "off", 200)
	settledPasskey(t, h, a, "Ada's key")
	d, ex := webDeviceWith(t, h, publicLine)
	setPublicLinks(t, h, a, true)

	// Root on the device withdraws consent (the next report has no :public).
	l1 := makeLink(t, h, a, d.id, ex.ID, 1)
	v := follow(t, h, l1.URL)
	d.client.Close()
	d.connect(t, h, "agent v2 os=linux ver=15 svc=10000:http:localhost:8123")
	waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })
	serveWebPage(t, d)
	h.app.Tunnel.SyncExtra(t.Context(), d.id)
	waitExtras(t, h, d.id, func(es []extraView) bool { return es[0].Forwarded })
	linkFails(t, v, "after consent was withdrawn")
	wantAudit(t, h, "device.service_public_withdrawn", "device:"+d.id, 1)
	if es := webExtras(t, h, d.id); es[0].ID != ex.ID || es[0].State != "approved" {
		t.Fatalf("withdrawing consent must keep the service as it is: %+v", es)
	}
	if st, b := h.call("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/public-links", map[string]any{"hours": 1}); st != 409 || code(b) != "SERVICE_NOT_PUBLIC" {
		t.Fatalf("share without consent: %d %v", st, b)
	}
	if err := h.app.API.ExpireWebSignIns(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ls := publicLinks(t, h, d.id); len(ls) != 1 || ls[0].Live || ls[0].EndReason != "consent_withdrawn" {
		t.Fatalf("after the sweep: %+v", ls)
	}
	wantAudit(t, h, "service.public_end", "device:"+d.id, 1)

	// Consent given again: a new link works; the old one stays ended.
	d.client.Close()
	d.connect(t, h, publicLine)
	waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })
	serveWebPage(t, d)
	h.app.Tunnel.SyncExtra(t.Context(), d.id)
	waitExtras(t, h, d.id, func(es []extraView) bool { return es[0].Forwarded })
	linkFails(t, v, "the old link after consent came back")
	l2 := makeLink(t, h, a, d.id, ex.ID, 1)
	v2 := follow(t, h, l2.URL)
	if st, _, _ := v2.req("GET", "/", nil); st != 200 {
		t.Fatalf("new link: %d", st)
	}

	// At risk: stops at once, and nothing new can be made.
	if err := h.app.Store.Update(func(st *model.State) error {
		st.DevicePosture[d.id] = &model.DevicePosture{State: model.PostureAtRisk}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	linkFails(t, v2, "device at risk")
	if err := h.app.Store.Update(func(st *model.State) error { delete(st.DevicePosture, d.id); return nil }); err != nil {
		t.Fatal(err)
	}
	linkFails(t, v2, "a link that ended at risk, after the device was cleared")
	l3 := makeLink(t, h, a, d.id, ex.ID, 1)
	v2 = follow(t, h, l3.URL)
	if st, _, _ := v2.req("GET", "/", nil); st != 200 {
		t.Fatalf("a new link after clearing: %d", st)
	}

	// Public links off: every link stops.
	setPublicLinks(t, h, a, false)
	linkFails(t, v2, "public links off")
	setPublicLinks(t, h, a, true)
	linkFails(t, v2, "a link does not come back when sharing is turned on again")
}

func TestPublicLinkStopsWhenTheCreatorLosesAccess(t *testing.T) {
	h := startWith(t, map[string]string{"RH_SERVICE_DOMAIN": webDomain})
	a := wt.New(wt.ES256)
	setPolicy(t, h, "off", 200)
	settledPasskey(t, h, a, "Ada's key")
	d, ex := webDeviceWith(t, h, publicLine)
	setPublicLinks(t, h, a, true)
	// Another admin makes the link, then becomes a viewer.
	bo := h.as(newUser(t, h, "bo@example.com", model.RoleAdmin))
	b := wt.New(wt.ES256)
	settledPasskey(t, bo, b, "Bo's key")
	l := makeLink(t, bo, b, d.id, ex.ID, 1)
	v := follow(t, h, l.URL)
	if err := h.app.Store.Update(func(st *model.State) error {
		for _, u := range st.Users {
			if u.Email == "bo@example.com" {
				u.Role = model.RoleViewer
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	linkFails(t, v, "the creator became a viewer")
}

func TestPublicLinkDeniedPaths(t *testing.T) {
	h := startWith(t, map[string]string{"RH_SERVICE_DOMAIN": webDomain})
	a := wt.New(wt.ES256)
	setPolicy(t, h, "off", 200)
	settledPasskey(t, h, a, "Ada's key")
	d, ex := webDeviceWith(t, h, publicLine)
	setPublicLinks(t, h, a, true)
	l := makeLink(t, h, a, d.id, ex.ID, 1)
	base := "/api/v1/devices/" + d.id
	create := base + "/extra-services/" + ex.ID + "/public-links"

	other := newGroup(t, h, "Other")
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "out@example.com", "role": "operator", "group_ids": []string{other}}, 201, &u)
	outsider := h.as(u.Data.ID)
	for _, c := range [][2]string{{"POST", create}, {"GET", base + "/public-links"}, {"DELETE", base + "/public-links/" + l.ID}} {
		if st, _ := outsider.call(c[0], c[1], map[string]any{"hours": 1}); st != 404 {
			t.Fatalf("outsider %s %s: %d", c[0], c[1], st)
		}
	}
	var dv struct {
		Data struct {
			GroupID string `json:"group_id"`
		}
	}
	h.do("GET", base, nil, 200, &dv)
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{dv.Data.GroupID}}, 201, &u)
	viewer := h.as(u.Data.ID)
	if st, _ := viewer.call("POST", create, map[string]any{"hours": 1}); st != 403 {
		t.Fatalf("a viewer shares: %d", st)
	}
	if st, _ := viewer.call("DELETE", base+"/public-links/"+l.ID, nil); st != 403 {
		t.Fatalf("a viewer revokes: %d", st)
	}
	if st, _ := viewer.call("GET", base+"/public-links", nil); st != 200 {
		t.Fatalf("a viewer lists: %d", st)
	}
	// Another device's link is not found through this device.
	d2 := newDevice(t, h, "other")
	if st, _ := h.call("DELETE", "/api/v1/devices/"+d2+"/public-links/"+l.ID, nil); st != 404 {
		t.Fatalf("revoke through another device: %d", st)
	}
	if st, _ := h.call("DELETE", base+"/public-links/pub_nope", nil); st != 404 {
		t.Fatalf("revoke a link that does not exist: %d", st)
	}
	// Five live links per service.
	for range model.PublicLinksPerSvc - 1 {
		makeLink(t, h, a, d.id, ex.ID, 1)
	}
	st, b := h.call("POST", create, map[string]any{"hours": 1})
	if st == 403 && code(b) == "STEPUP_REQUIRED" {
		chID, ch, _ := stepUpChallenge(t, st, b)
		confirm(t, h, a, chID, ch)
		st, b = h.call("POST", create, map[string]any{"hours": 1})
	}
	if st != 409 || code(b) != "PUBLIC_LINK_LIMIT" {
		t.Fatalf("a sixth link: %d %v", st, b)
	}
	// An expired link stops, and the sweep records it.
	if err := h.app.Store.Update(func(st *model.State) error {
		st.PublicLinks[l.ID].ExpiresAt = time.Now().Add(-time.Second)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.app.API.ExpireWebSignIns(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, x := range publicLinks(t, h, d.id) {
		if x.ID == l.ID && (x.Live || x.EndReason != "expired") {
			t.Fatalf("expired link: %+v", x)
		}
	}
}

// Only web pages the device allows, only approved ones, only with a domain.
func TestPublicLinkRefusedServices(t *testing.T) {
	h := startWith(t, map[string]string{"RH_SERVICE_DOMAIN": webDomain})
	a := wt.New(wt.ES256)
	setPolicy(t, h, "off", 200)
	settledPasskey(t, h, a, "Ada's key")
	setPublicLinks(t, h, a, true)
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "nas", "agent v2 os=linux ver=15 svc=10000:http:localhost:8123:public,10001:ssh:localhost:2222:public")
	es := waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 2 })
	for _, ex := range es {
		st, b := h.call("POST", "/api/v1/devices/"+d.id+"/extra-services/"+ex.ID+"/public-links", map[string]any{"hours": 1})
		want := map[string]string{"http": "SERVICE_NOT_APPROVED", "ssh": "SERVICE_NOT_PUBLIC"}[ex.Kind]
		if st != 409 || code(b) != want {
			t.Fatalf("%s: %d %v, want %s", ex.Kind, st, b, want)
		}
	}
	h2 := start(t)
	ops2 := newGroup(t, h2, "Ops")
	d2 := enrollTaskDevice(t, h2, ops2, "nas", publicLine)
	ex2 := waitExtras(t, h2, d2.id, func(es []extraView) bool { return len(es) == 1 })[0]
	if st, b := h2.call("POST", "/api/v1/devices/"+d2.id+"/extra-services/"+ex2.ID+"/public-links", map[string]any{"hours": 1}); st != 409 || code(b) != "WEB_PAGES_OFF" {
		t.Fatalf("no service domain: %d %v", st, b)
	}
}
