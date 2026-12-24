package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wt "github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

type certView struct {
	ID            string     `json:"id"`
	CertSeen      string     `json:"cert_seen"`
	CertChanged   string     `json:"cert_changed"`
	CertChangedAt *time.Time `json:"cert_changed_at"`
	CertAny       bool       `json:"cert_any"`
}

func certOf(t *testing.T, h *harness, devID string) certView {
	t.Helper()
	var v struct {
		Data struct {
			ExtraServices []certView `json:"extra_services"`
		} `json:"data"`
	}
	h.do("GET", "/api/v1/devices/"+devID, nil, 200, &v)
	return v.Data.ExtraServices[0]
}

func newCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "device"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	pairs := make([]string, len(sum))
	for i, b := range sum {
		pairs[i] = hex.EncodeToString([]byte{b})
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, strings.Join(pairs, ":")
}

// ADR-0021 5b: an https page's first certificate is remembered; a different
// one shows a warning the person may continue past (audited), is recorded
// for admins (service.cert_changed), and an admin accepts it. A pin still
// wins; "any certificate" never warns; only admins change any of it.
func TestWebServiceCertificateRememberedOnFirstUse(t *testing.T) {
	h := startWith(t, map[string]string{"RH_SERVICE_DOMAIN": webDomain})
	ops := newGroup(t, h, "Ops")
	d := enrollTaskDevice(t, h, ops, "home", "agent v2 os=linux ver=14 svc=10000:https:localhost:8443")
	waitExtras(t, h, d.id, func(es []extraView) bool { return len(es) == 1 })
	ex := webExtras(t, h, d.id)[0]
	if ex.Kind != "https" {
		t.Fatalf("service: %+v", ex)
	}
	c1, fp1 := newCert(t)
	c2, fp2 := newCert(t)
	var cur atomic.Pointer[tls.Certificate]
	cur.Store(&c1)
	ln, err := d.client.Listen("tcp", "localhost:10000")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "DEVICE-PAGE") }),
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cur.Load(), nil }}}
	go srv.ServeTLS(ln, "", "") //nolint:errcheck // ends with the test's tunnel
	t.Cleanup(func() { srv.Close() })
	base := "/api/v1/devices/" + d.id + "/extra-services/" + ex.ID
	h.do("POST", base+"/approve", nil, 200, nil)
	waitExtras(t, h, d.id, func(es []extraView) bool { return es[0].Forwarded })

	b := open(t, h, d.id, ex.ID)
	if st, _, body := b.get("/"); st != 200 || body != "DEVICE-PAGE" {
		t.Fatalf("first use: %d %q", st, body)
	}
	if v := certOf(t, h, d.id); v.CertSeen != fp1 || v.CertChanged != "" || v.CertAny {
		t.Fatalf("remembered: %+v", v)
	}
	wantAudit(t, h, "device.service_certificate", "device:"+d.id, 1)

	cur.Store(&c2)
	b = open(t, h, d.id, ex.ID) // a new sign-in: no connection kept from before
	st, _, body := b.get("/")
	if st != 409 || strings.Contains(body, "DEVICE-PAGE") || !strings.Contains(body, fp1) || !strings.Contains(body, fp2) {
		t.Fatalf("changed: %d %q", st, body)
	}
	if v := certOf(t, h, d.id); v.CertSeen != fp1 || v.CertChanged != fp2 || v.CertChangedAt == nil {
		t.Fatalf("change recorded: %+v", v)
	}
	b.get("/") // the same change again records nothing more
	wantAudit(t, h, "service.cert_changed", "device:"+d.id, 1)
	// Back to the remembered one: the change is no longer current, so it
	// cannot be accepted, and the same change later is recorded again
	// (internal/device tests the limits on a page that keeps flipping).
	cur.Store(&c1)
	if st, _, _ := open(t, h, d.id, ex.ID).get("/"); st != 200 {
		t.Fatalf("back to the remembered certificate: %d", st)
	}
	if v := certOf(t, h, d.id); v.CertChanged != "" || v.CertSeen != fp1 {
		t.Fatalf("after going back: %+v", v)
	}
	if st, _ := h.call("PUT", base+"/certificate", map[string]any{"accept": fp2}); st != 409 {
		t.Fatalf("accept a change that is no longer current: %d", st)
	}
	cur.Store(&c2)
	b = open(t, h, d.id, ex.ID)
	if st, _, _ := b.get("/"); st != 409 {
		t.Fatalf("changed again: %d", st)
	}
	if v := certOf(t, h, d.id); v.CertChanged != fp2 {
		t.Fatalf("changed again, recorded: %+v", v)
	}
	wantAudit(t, h, "service.cert_changed", "device:"+d.id, 3) // changed, restored, changed

	// Continue anyway, for this sign-in only.
	req, _ := http.NewRequest("POST", h.srv.URL+"/__remotehound/certificate", strings.NewReader(url.Values{"fp": {fp2}}.Encode()))
	req.Host = b.host
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://"+b.host)
	req.Header.Set("Cookie", b.cookie)
	res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 303 {
		t.Fatalf("continue: %d", res.StatusCode)
	}
	if st, _, body := b.get("/"); st != 200 || body != "DEVICE-PAGE" {
		t.Fatalf("after continue: %d %q", st, body)
	}
	wantAudit(t, h, "session.web_cert_changed", "device:"+d.id, 1)
	if st, _, _ := open(t, h, d.id, ex.ID).get("/"); st != 409 {
		t.Fatalf("another sign-in after one person continued: %d", st)
	}

	// Only admins decide; others get 404 across groups, 403 within.
	other := newGroup(t, h, "Other")
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "out@example.com", "role": "operator", "group_ids": []string{other}}, 201, &u)
	if st, _ := h.as(u.Data.ID).call("PUT", base+"/certificate", map[string]any{"accept": fp2}); st != 404 {
		t.Fatalf("someone in another group: %d", st)
	}
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{ops}}, 201, &u)
	operator := h.as(u.Data.ID)
	for _, m := range []map[string]any{{"accept": fp2}, {"any": true}, {"fingerprint": ""}} {
		if st, _ := operator.call("PUT", base+"/certificate", m); st != 403 {
			t.Fatalf("operator %v: %d", m, st)
		}
	}
	for _, bad := range []map[string]any{{}, {"any": true, "accept": fp2}, {"accept": "nope"}, {"accept": fp1}} {
		if st, _ := h.call("PUT", base+"/certificate", bad); st != 400 && st != 409 {
			t.Fatalf("bad body %v: %d", bad, st)
		}
	}
	// Accept: the new one is remembered and nobody sees the warning.
	h.do("PUT", base+"/certificate", map[string]any{"accept": fp2}, 200, nil)
	if v := certOf(t, h, d.id); v.CertSeen != fp2 || v.CertChanged != "" {
		t.Fatalf("accepted: %+v", v)
	}
	if st, _, _ := open(t, h, d.id, ex.ID).get("/"); st != 200 {
		t.Fatalf("after accept: %d", st)
	}

	// Any certificate: a new one never warns.
	h.do("PUT", base+"/certificate", map[string]any{"any": true}, 200, nil)
	cur.Store(&c1)
	if st, _, _ := open(t, h, d.id, ex.ID).get("/"); st != 200 {
		t.Fatalf("any: %d", st)
	}
	// A pin is still a hard refusal, with no way past it.
	h.do("PUT", base+"/certificate", map[string]any{"fingerprint": fp2}, 200, nil)
	if v := certOf(t, h, d.id); v.CertAny {
		t.Fatal("a pin left any on")
	}
	if st, _, body := open(t, h, d.id, ex.ID).get("/"); st != 502 || strings.Contains(body, "Continue anyway") {
		t.Fatalf("pin: %d %q", st, body)
	}
	// With a passkey, a change is confirmed under its own step-up action.
	registerPasskey(t, h, wt.New(wt.ES256), "Ada key")
	code, resp := h.call("PUT", base+"/certificate", map[string]any{"fingerprint": ""})
	if _, _, action := stepUpChallenge(t, code, resp); action != "device.service_certificate" {
		t.Fatalf("step-up action %q", action)
	}
}
