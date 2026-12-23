// @feature:devices
package device

import (
	"sync"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/svcproxy"
)

type certFixture struct {
	t      *testing.T
	s      *Service
	fs     store.Store
	tgt    svcproxy.Target
	admin  *authz.Actor
	mu     sync.Mutex
	mailed int
}

func newCertFixture(t *testing.T) *certFixture {
	t.Helper()
	dir := t.TempDir()
	fs, err := store.Open(dir, func(s *model.State) { s.Settings = model.DefaultSettings("https://rh", "rh", 2222) })
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Update(func(st *model.State) error {
		st.Devices["dev_1"] = &model.Device{Meta: model.Meta{ID: "dev_1"}, Name: "home", GroupID: "grp_a", Status: model.DeviceActive,
			ExtraServices: []model.Service{{ID: "svc_1", Kind: model.KindHTTPS, RemotePort: 10000, TargetHost: "localhost", TargetPort: 443,
				State: model.ServiceApproved, WebHost: "abcdefghij"}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f := &certFixture{t: t, s: &Service{Store: fs, Audit: log}, fs: fs,
		tgt:   svcproxy.Target{DeviceID: "dev_1", ServiceID: "svc_1", Kind: model.KindHTTPS},
		admin: &authz.Actor{UserID: "usr_admin", Role: model.RoleAdmin}}
	log.Subscribe(func(e audit.Event) {
		if m, _ := e.Attrs["mail"].(bool); e.Event == "service.cert_changed" && m {
			f.mu.Lock()
			f.mailed++
			f.mu.Unlock()
		}
	})
	return f
}

func (f *certFixture) state() model.Service {
	var ex model.Service
	f.fs.View(func(st *model.State) { ex = *st.Devices["dev_1"].ExtraService("svc_1") })
	return ex
}

func (f *certFixture) mails() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.mailed
}

// later moves the in-memory limits and the recorded change time back by d,
// as if d had passed.
func (f *certFixture) later(d time.Duration) {
	f.t.Helper()
	f.s.certMu.Lock()
	for _, m := range []map[string]time.Time{f.s.certRecorded, f.s.certMailed, f.s.certBack} {
		for k, v := range m {
			m[k] = v.Add(-d)
		}
	}
	f.s.certMu.Unlock()
	if err := f.fs.Update(func(st *model.State) error {
		ex := st.Devices["dev_1"].ExtraService("svc_1")
		if ex.CertChangedAt != nil {
			at := ex.CertChangedAt.Add(-d)
			ex.CertChangedAt = &at
		}
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
}

// ADR-0021 5b: the first certificate is remembered; changes and restores are
// written at most once a minute per service and mailed at most once every
// 10 minutes, whatever the page alternates between.
func TestWebCertificateRecords(t *testing.T) {
	f := newCertFixture(t)
	s, tgt := f.s, f.tgt
	if got := s.WebCertSeen(tgt, "aa"); got != "aa" || f.state().CertSeen != "aa" {
		t.Fatalf("first use: %q %+v", got, f.state())
	}
	if got := s.WebCertSeen(tgt, "bb"); got != "aa" {
		t.Fatalf("a second certificate replaced the first: %q", got)
	}
	s.WebCertChanged(tgt, "aa", "bb")
	if ex := f.state(); ex.CertChanged != "bb" || ex.CertChangedAt == nil || f.mails() != 1 {
		t.Fatalf("change: %+v, %d mails", ex, f.mails())
	}
	// A page flipping certificates: the first 4 writes go through, then
	// nothing until the budget refills.
	s.WebCertChanged(tgt, "aa", "cc")
	s.WebCertSeen(tgt, "aa") // restore
	s.WebCertChanged(tgt, "aa", "bb")
	s.WebCertSeen(tgt, "aa") // the fifth: not written
	if ex := f.state(); ex.CertChanged != "bb" {
		t.Fatalf("within the minute: %+v", ex)
	}
	f.later(time.Minute)
	s.WebCertSeen(tgt, "aa") // back to the remembered one
	if ex := f.state(); ex.CertChanged != "" || ex.CertSeen != "aa" {
		t.Fatalf("restore: %+v", ex)
	}
	f.later(time.Minute)
	s.WebCertChanged(tgt, "aa", "bb") // and again: recorded, but the mail waits for 10 minutes
	if ex := f.state(); ex.CertChanged != "bb" {
		t.Fatalf("change again: %+v", ex)
	}
	if n := f.mails(); n != 1 {
		t.Fatalf("mails: %d", n)
	}
	f.later(10 * time.Minute)
	s.WebCertChanged(tgt, "aa", "cc")
	if ex := f.state(); ex.CertChanged != "cc" {
		t.Fatalf("another: %+v", ex)
	}
	if n := f.mails(); n != 2 {
		t.Fatalf("mails after 10 minutes: %d", n)
	}
	if got := s.WebCertSeen(svcproxy.Target{DeviceID: "dev_1", ServiceID: "svc_x"}, "aa"); got != "" {
		t.Fatalf("unknown service: %q", got)
	}
}

// Accept takes only a change that is still current: once the remembered
// certificate was seen again, even within the write limit, it is refused.
// An accept resets the limits, so the next change mails at once.
func TestWebCertificateAccept(t *testing.T) {
	f := newCertFixture(t)
	s, tgt := f.s, f.tgt
	s.WebCertSeen(tgt, "aa")
	for _, fp := range []string{"bb", "cc", "bb", "cc"} { // the budget, spent
		s.WebCertChanged(tgt, "aa", fp)
	}
	f.later(time.Second)
	s.WebCertSeen(tgt, "aa") // over the budget: not written...
	if ex := f.state(); ex.CertChanged != "cc" {
		t.Fatalf("restore written over the budget: %+v", ex)
	}
	if _, err := s.SetExtraCertificate(t.Context(), f.admin, "dev_1", "svc_1", CertChange{Accept: "cc"}); err == nil {
		t.Fatal("...yet accepted: a change the page no longer presents")
	}
	f.later(2 * time.Minute)
	s.WebCertChanged(tgt, "aa", "cc") // the same change after that sighting is a new one, and current
	if _, err := s.SetExtraCertificate(t.Context(), f.admin, "dev_1", "svc_1", CertChange{Accept: "cc"}); err != nil {
		t.Fatalf("accept a current change: %v", err)
	}
	if ex := f.state(); ex.CertSeen != "cc" || ex.CertChanged != "" {
		t.Fatalf("accepted: %+v", ex)
	}
	before := f.mails()
	s.WebCertChanged(tgt, "cc", "dd")
	if ex := f.state(); ex.CertChanged != "dd" {
		t.Fatalf("after accept: %+v", ex)
	}
	if n := f.mails(); n != before+1 {
		t.Fatalf("mails after accept: %d", n-before)
	}
	if _, err := s.SetExtraCertificate(t.Context(), f.admin, "dev_1", "svc_1", CertChange{Accept: "ee"}); err == nil {
		t.Fatal("accepted a certificate the page never presented")
	}
}

// Pinning settles a change; unpinning remembers the pin; turning "any" on
// or off forgets what was remembered.
func TestWebCertificateModes(t *testing.T) {
	f := newCertFixture(t)
	s, tgt := f.s, f.tgt
	set := func(ch CertChange) {
		t.Helper()
		if _, err := s.SetExtraCertificate(t.Context(), f.admin, "dev_1", "svc_1", ch); err != nil {
			t.Fatal(err)
		}
	}
	s.WebCertSeen(tgt, "aa")
	s.WebCertChanged(tgt, "aa", "bb")
	pin, none := "pp", ""
	set(CertChange{Pin: &pin})
	if ex := f.state(); ex.CertFingerprint != "pp" || ex.CertChanged != "" {
		t.Fatalf("pin: %+v", ex)
	}
	set(CertChange{Pin: &none})
	if ex := f.state(); ex.CertFingerprint != "" || ex.CertSeen != "pp" {
		t.Fatalf("unpin: %+v", ex)
	}
	on, off := true, false
	set(CertChange{Any: &on})
	if ex := f.state(); !ex.CertAny || ex.CertSeen != "" || ex.CertFingerprint != "" {
		t.Fatalf("any on: %+v", ex)
	}
	set(CertChange{Any: &off})
	if ex := f.state(); ex.CertAny || ex.CertSeen != "" {
		t.Fatalf("any off: %+v", ex)
	}
	if got := s.WebCertSeen(tgt, "cc"); got != "cc" {
		t.Fatalf("the next certificate was not remembered afresh: %q", got)
	}
}
