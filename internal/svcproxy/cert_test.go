package svcproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// certHooks remembers certificates like the device layer does (ADR-0021 5b).
type certHooks struct {
	*pubHooks
	cmu        sync.Mutex
	remembered string
	changed    []string
	continued  []string
}

func (h *certHooks) CertSeen(_ Target, fp string) string {
	h.cmu.Lock()
	defer h.cmu.Unlock()
	if h.remembered == "" {
		h.remembered = fp
	}
	return h.remembered
}
func (h *certHooks) CertChanged(_ Target, _, fp string) {
	h.cmu.Lock()
	defer h.cmu.Unlock()
	h.changed = append(h.changed, fp)
}
func (h *certHooks) CertContinued(_ *http.Request, o Owner, _ Target, _, fp string) {
	h.cmu.Lock()
	defer h.cmu.Unlock()
	h.continued = append(h.continued, o.UserID+" "+fp)
}

// tlsUpstream serves body with a certificate of its own.
func tlsUpstream(t *testing.T, body string) (*httptest.Server, string) {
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
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	up.StartTLS()
	t.Cleanup(up.Close)
	return up, Fingerprint(der)
}

func setupCert(t *testing.T, tgt Target) (*Proxy, *certHooks, string) {
	t.Helper()
	p, ph, key := setupPublic(t, http.NotFoundHandler())
	ph.target, ph.pt.Target = tgt, tgt
	h := &certHooks{pubHooks: ph}
	p.Hooks = h
	return p, h, key
}

func (h *certHooks) point(addr string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.addr = addr
}

var httpsTarget = Target{DeviceID: "dev_1", ServiceID: "svc_1", Kind: "https", TargetHost: "192.168.1.1", TargetPort: 443}

// The first certificate is remembered; a different one later shows a
// warning instead of the page, until the person continues past it, for
// their sign-in only.
func TestCertificateRememberedOnFirstUse(t *testing.T) {
	first, fp1 := tlsUpstream(t, "FIRST")
	second, fp2 := tlsUpstream(t, "IMPOSTOR")
	p, h, _ := setupCert(t, httpsTarget)
	h.point(first.Listener.Addr().String())
	page := "https://" + label + ".rh-services.net/"
	ck := signIn(t, p, h.fakeHooks)
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 200 || w.Body.String() != "FIRST" {
		t.Fatalf("first use: %d %s", w.Code, w.Body)
	}
	if h.remembered != fp1 {
		t.Fatalf("remembered %q", h.remembered)
	}
	p.EndAll() // no connection kept from before the change
	h.point(second.Listener.Addr().String())
	ck = signIn(t, p, h.fakeHooks)
	w := do(p, "GET", page, map[string]string{"Cookie": ck})
	body := w.Body.String()
	if w.Code != http.StatusConflict || strings.Contains(body, "IMPOSTOR") || !strings.Contains(body, fp1) || !strings.Contains(body, fp2) ||
		!strings.Contains(body, "Continue anyway") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'self'") {
		t.Fatalf("warning: %d %v %s", w.Code, w.Header(), body)
	}
	if len(h.changed) != 1 || h.changed[0] != fp2 {
		t.Fatalf("changed: %v", h.changed)
	}
	post := func(fp, cookie string, hdr map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", page[:len(page)-1]+CertPath, strings.NewReader(url.Values{"fp": {fp}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Cookie", cookie)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		rw := httptest.NewRecorder()
		p.ServeHTTP(rw, r)
		return rw
	}
	same := map[string]string{"Origin": "https://" + label + ".rh-services.net", "Sec-Fetch-Site": "same-origin",
		"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1"}
	// A script's fetch, even from the page's own origin, sees no fingerprint
	// and cannot continue.
	if w := do(p, "GET", page, map[string]string{"Cookie": ck, "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "same-origin"}); w.Code != http.StatusConflict ||
		strings.Contains(w.Body.String(), fp2) {
		t.Fatalf("a script saw the fingerprint: %d %s", w.Code, w.Body)
	}
	script := map[string]string{"Origin": "https://" + label + ".rh-services.net", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
	if w := post(fp2, ck, script); w.Code != http.StatusForbidden {
		t.Fatalf("a script continued: %d", w.Code)
	}
	submitted := map[string]string{"Origin": "https://" + label + ".rh-services.net", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
	if w := post(fp2, ck, submitted); w.Code != http.StatusForbidden {
		t.Fatalf("form.submit() without a click continued: %d", w.Code)
	}
	// Refused: another certificate than the one shown, a GET, a post from
	// another page, no sign-in.
	if w := post(fp1, ck, same); w.Code != http.StatusConflict {
		t.Fatalf("continue with another fingerprint: %d", w.Code)
	}
	if w := do(p, "GET", page[:len(page)-1]+CertPath, map[string]string{"Cookie": ck}); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("continue by GET: %d", w.Code)
	}
	if w := post(fp2, ck, map[string]string{"Origin": "https://zzzzz23456.rh-services.net", "Sec-Fetch-Site": "same-site"}); w.Code != http.StatusForbidden {
		t.Fatalf("continue from another page: %d", w.Code)
	}
	if w := post(fp2, "", same); w.Code == http.StatusSeeOther {
		t.Fatalf("continue without a sign-in: %d", w.Code)
	}
	if len(h.continued) != 0 {
		t.Fatalf("recorded: %v", h.continued)
	}
	if w := post(fp2, ck, same); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("continue: %d %s", w.Code, w.Body)
	}
	if len(h.continued) != 1 || h.continued[0] != owner.UserID+" "+fp2 {
		t.Fatalf("continued: %v", h.continued)
	}
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 200 || w.Body.String() != "IMPOSTOR" {
		t.Fatalf("after continue: %d %s", w.Code, w.Body)
	}
	if len(h.changed) < 2 {
		t.Fatalf("a continued sign-in stopped reporting the change: %v", h.changed)
	}
	if h.remembered != fp1 {
		t.Fatal("continuing changed the remembered certificate")
	}
	// Another sign-in still sees the warning.
	ck2 := signIn(t, p, h.fakeHooks)
	if w := do(p, "GET", page, map[string]string{"Cookie": ck2}); w.Code != http.StatusConflict {
		t.Fatalf("a second sign-in: %d", w.Code)
	}
	// An admin accepts it: no warning any more.
	h.cmu.Lock()
	h.remembered = fp2
	h.cmu.Unlock()
	if w := do(p, "GET", page, map[string]string{"Cookie": ck2}); w.Code != 200 {
		t.Fatalf("after accept: %d", w.Code)
	}
}

// A pin is still a hard refusal; "any certificate" never warns.
func TestCertificatePinAndAny(t *testing.T) {
	up, fp := tlsUpstream(t, "OK")
	page := "https://" + label + ".rh-services.net/"
	pinned := httpsTarget
	pinned.CertFingerprint = strings.Repeat("ab:", 31) + "ab"
	p, h, _ := setupCert(t, pinned)
	h.point(up.Listener.Addr().String())
	h.remembered = fp
	ck := signIn(t, p, h.fakeHooks)
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "Continue anyway") {
		t.Fatalf("pin: %d %s", w.Code, w.Body)
	}
	anyCert := httpsTarget
	anyCert.CertAny = true
	p, h, _ = setupCert(t, anyCert)
	h.point(up.Listener.Addr().String())
	h.remembered = strings.Repeat("cd:", 31) + "cd"
	ck = signIn(t, p, h.fakeHooks)
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code != 200 {
		t.Fatalf("any: %d %s", w.Code, w.Body)
	}
	if len(h.changed) != 0 {
		t.Fatalf("any recorded a change: %v", h.changed)
	}
	// Turning "any" on or off ends sign-ins made under the other.
	h.mu.Lock()
	h.target.CertAny = false
	h.mu.Unlock()
	if w := do(p, "GET", page, map[string]string{"Cookie": ck}); w.Code == 200 {
		t.Fatalf("a sign-in outlived the change of mode: %d", w.Code)
	}
}

// A public link's visitors never see the warning: the link's page is gone
// until an admin accepts the certificate.
func TestCertificateChangedStopsPublicLink(t *testing.T) {
	up, _ := tlsUpstream(t, "IMPOSTOR")
	p, h, key := setupCert(t, httpsTarget)
	h.point(up.Listener.Addr().String())
	h.remembered = strings.Repeat("ab:", 31) + "ab"
	ck := visit(t, p, key)
	w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck})
	if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "IMPOSTOR") || strings.Contains(w.Body.String(), "Continue anyway") {
		t.Fatalf("public: %d %s", w.Code, w.Body)
	}
	if len(h.changed) != 1 {
		t.Fatalf("changed: %v", h.changed)
	}
	h.cmu.Lock()
	h.remembered = ""
	h.cmu.Unlock()
	if w := do(p, "GET", pubURL("/"), map[string]string{"Cookie": ck}); w.Code != 200 {
		t.Fatalf("after accept: %d", w.Code)
	}
}

// A server that presents a certificate without holding its key (a replayed
// certificate) fails the handshake before anything is remembered or
// recorded: the decision is made only after the handshake completes.
func TestReplayedCertificateRecordsNothing(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "device"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "IMPOSTOR") }))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: other}}}
	up.Config.ErrorLog = nil
	up.StartTLS()
	t.Cleanup(up.Close)
	for _, remembered := range []string{"", Fingerprint(der)} {
		p, h, _ := setupCert(t, httpsTarget)
		h.point(up.Listener.Addr().String())
		h.remembered = remembered
		ck := signIn(t, p, h.fakeHooks)
		if w := do(p, "GET", "https://"+label+".rh-services.net/", map[string]string{"Cookie": ck}); w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "IMPOSTOR") {
			t.Fatalf("remembered %q: %d %s", remembered, w.Code, w.Body)
		}
		if h.remembered != remembered || len(h.changed) != 0 {
			t.Fatalf("remembered %q: now %q, changed %v", remembered, h.remembered, h.changed)
		}
	}
}
