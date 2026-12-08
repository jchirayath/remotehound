// @feature:settings @feature:notifications
package geo

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/httpx"
	"github.com/jchirayath/remotehound/internal/core/store"
)

// fakeDBIP serves gzip'd test databases at DB-IP's paths and counts requests.
type fakeDBIP struct {
	mu    sync.Mutex
	files map[string][]byte // "country-lite-2026-12" → gzip'd body
	hits  []string
}

func (f *fakeDBIP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/free/dbip-"), ".mmdb.gz")
	f.hits = append(f.hits, name)
	b, ok := f.files[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(b)
}

func (f *fakeDBIP) put(name string, raw []byte) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	f.mu.Lock()
	f.files[name] = buf.Bytes()
	f.mu.Unlock()
}

func (f *fakeDBIP) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.hits) }

// Public addresses only: the tests use documentation-like public ranges.
var (
	pubDE = entry{"81.2.69.0/24", map[string]any{
		"country":      map[string]any{"iso_code": "DE", "names": map[string]any{"en": "Germany"}},
		"city":         map[string]any{"names": map[string]any{"en": "Berlin"}},
		"subdivisions": []any{map[string]any{"names": map[string]any{"en": "Land Berlin"}}},
	}}
	pubUS  = entry{"8.8.8.0/24", country("US", "United States")}
	asnRec = entry{"8.8.8.0/24", map[string]any{"autonomous_system_number": 15169, "autonomous_system_organization": "Google LLC"}}
)

func epochOf(y int, m time.Month) int { return int(time.Date(y, m, 1, 0, 0, 0, 0, time.UTC).Unix()) }

type rig struct {
	svc        *Service
	srv        *fakeDBIP
	on, city   bool
	now        time.Time
	blobs      *store.Blobs
	httpServer *httptest.Server
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{srv: &fakeDBIP{files: map[string][]byte{}}, now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	r.httpServer = httptest.NewServer(r.srv)
	t.Cleanup(r.httpServer.Close)
	r.blobs = store.NewBlobs(t.TempDir())
	r.svc = r.service()
	return r
}

func (r *rig) service() *Service {
	return &Service{
		Blobs: r.blobs, BaseURL: r.httpServer.URL + "/free",
		HTTP:   httpx.New(httpx.Options{Timeout: 5 * time.Second, Retries: 1, AllowPrivate: []string{"127.0.0.1"}}),
		Wanted: func() (bool, bool) { return r.on, r.city },
		Now:    func() time.Time { return r.now },
	}
}

func (r *rig) publish(t *testing.T, ed string, y int, m time.Month, entries ...entry) {
	t.Helper()
	testEpoch = epochOf(y, m)
	t.Cleanup(func() { testEpoch = 1764547200 })
	typ := map[string]string{EditionCountry: "DBIP-Country-Lite", EditionCity: "DBIP-City-Lite", EditionASN: "DBIP-ASN-Lite (compat=GeoLite2-ASN)"}[ed]
	r.srv.put(ed+"-"+time.Date(y, m, 1, 0, 0, 0, 0, time.UTC).Format("2006-01"), buildMMDB(t, 6, 24, typ, entries))
}

func TestOffDownloadsNothingAndAnswersNothing(t *testing.T) {
	r := newRig(t)
	r.publish(t, EditionCountry, 2026, 12, pubUS)
	if err := r.svc.Update(context.Background()); err != nil || r.srv.count() != 0 {
		t.Fatalf("off: %v, %d requests", err, r.srv.count())
	}
	if _, ok := r.svc.Lookup("8.8.8.8"); ok {
		t.Fatal("answered while off")
	}
	if st := r.svc.Status(); st.State != "off" {
		t.Fatalf("status %+v", st)
	}
}

func TestDownloadLookupAndMonthlyRefresh(t *testing.T) {
	r := newRig(t)
	r.on = true
	r.publish(t, EditionCountry, 2026, 12, pubUS, entry{"81.2.69.0/24", country("DE", "Germany")})
	r.publish(t, EditionASN, 2026, 12, asnRec)
	if st := r.svc.Status(); st.State != "waiting" {
		t.Fatalf("before the first download: %+v", st)
	}
	if err := r.svc.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	loc, ok := r.svc.Lookup("8.8.8.8")
	if !ok || loc.CountryCode != "US" || loc.ASN != 15169 || loc.Org != "Google LLC" {
		t.Fatalf("lookup: %+v", loc)
	}
	if got := loc.String(); got != "United States · AS15169 Google LLC" {
		t.Fatalf("string %q", got)
	}
	if loc, _ := r.svc.Lookup("81.2.69.160"); loc.City != "" || loc.Country != "Germany" {
		t.Fatalf("country edition carries no city: %+v", loc)
	}
	for _, private := range []string{"10.0.0.1", "127.0.0.1", "192.168.1.204", "::1", "fe80::1", "not an ip"} {
		if _, ok := r.svc.Lookup(private); ok {
			t.Errorf("%s looked up", private)
		}
	}
	if st := r.svc.Status(); st.State != "ready" || len(st.Files) != 2 || st.Error != "" {
		t.Fatalf("status %+v", st)
	}
	// The same month again: no requests.
	n := r.srv.count()
	if err := r.svc.Update(context.Background()); err != nil || r.srv.count() != n {
		t.Fatalf("re-checked a current file: %v, %d → %d requests", err, n, r.srv.count())
	}
	// A restart reads the files on disk without downloading.
	r2 := r.service()
	r2.Load()
	if loc, ok := r2.Lookup("8.8.8.8"); !ok || loc.ASN != 15169 {
		t.Fatalf("after a restart: %+v", loc)
	}
	// January: the new month is fetched.
	r.now = time.Date(2027, 1, 3, 0, 0, 0, 0, time.UTC)
	r.publish(t, EditionCountry, 2027, 1, entry{"8.8.8.0/24", country("CA", "Canada")})
	r.publish(t, EditionASN, 2027, 1, asnRec)
	if err := r.svc.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if loc, _ := r.svc.Lookup("8.8.8.8"); loc.CountryCode != "CA" {
		t.Fatalf("not refreshed: %+v", loc)
	}
}

// Early in a month DB-IP may not have published yet: last month's is used,
// and nothing is downloaded twice.
func TestFallsBackToLastMonth(t *testing.T) {
	r := newRig(t)
	r.on = true
	r.now = time.Date(2027, 1, 1, 3, 0, 0, 0, time.UTC)
	r.publish(t, EditionCountry, 2026, 12, pubUS)
	r.publish(t, EditionASN, 2026, 12, asnRec)
	if err := r.svc.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.svc.Lookup("8.8.8.8"); !ok {
		t.Fatal("last month's file not used")
	}
	before := r.srv.count()
	if err := r.svc.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.srv.count() - before; got != 2 { // one probe per edition for January, no re-download
		t.Fatalf("%d requests on the second run", got)
	}
	// Neither month published: an error the Settings screen shows.
	r3 := newRig(t)
	r3.on = true
	if err := r3.svc.Update(context.Background()); err == nil || r3.svc.Status().Error == "" {
		t.Fatal("no error when nothing is published")
	}
}

// A damaged, mislabelled or oversized file is refused and the one in use stays.
func TestBadDownloadsKeepTheOldFile(t *testing.T) {
	r := newRig(t)
	r.on = true
	r.publish(t, EditionCountry, 2026, 11, pubUS)
	r.publish(t, EditionASN, 2026, 11, asnRec)
	r.now = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	if err := r.svc.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.now = time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	for name, body := range map[string]func(){
		"not gzip":   func() { r.srv.mu.Lock(); r.srv.files["country-lite-2026-12"] = []byte("<html>"); r.srv.mu.Unlock() },
		"not a mmdb": func() { r.srv.put("country-lite-2026-12", bytes.Repeat([]byte("x"), 5000)) },
		"wrong kind": func() {
			r.publish(t, EditionASN, 2026, 12, asnRec)
			r.srv.files["country-lite-2026-12"] = r.srv.files["asn-lite-2026-12"]
		},
		"damaged tree": func() {
			b := buildMMDB(t, 6, 24, "DBIP-Country-Lite", []entry{pubUS})
			r.srv.put("country-lite-2026-12", b[len(b)/2:])
		},
	} {
		body()
		if err := r.svc.Update(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if loc, ok := r.svc.Lookup("8.8.8.8"); !ok || loc.CountryCode != "US" {
			t.Errorf("%s: the old file was lost: %+v", name, loc)
		}
	}
}

func TestCityEditionAndSwitching(t *testing.T) {
	r := newRig(t)
	r.on, r.city = true, true
	r.publish(t, EditionCity, 2026, 12, pubDE)
	r.publish(t, EditionCountry, 2026, 12, pubUS)
	r.publish(t, EditionASN, 2026, 12, asnRec)
	if err := r.svc.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	loc, _ := r.svc.Lookup("81.2.69.160")
	if loc.String() != "Berlin, Land Berlin, Germany" {
		t.Fatalf("city: %q", loc.String())
	}
	r.city = false
	if err := r.svc.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if loc, ok := r.svc.Lookup("8.8.8.8"); !ok || loc.CountryCode != "US" {
		t.Fatalf("after switching to country: %+v", loc)
	}
	r.on = false
	_ = r.svc.Update(context.Background())
	if _, ok := r.svc.Lookup("8.8.8.8"); ok {
		t.Fatal("answers after being turned off")
	}
}

func TestStaleAfter45Days(t *testing.T) {
	r := newRig(t)
	r.on = true
	r.publish(t, EditionCountry, 2026, 10, pubUS)
	r.publish(t, EditionASN, 2026, 10, asnRec)
	r.now = time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
	_ = r.svc.Update(context.Background())
	r.now = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	if st := r.svc.Status(); st.State != "stale" {
		t.Fatalf("status %+v", st)
	}
}

func TestLocationStringAndClean(t *testing.T) {
	for _, c := range []struct {
		l    Location
		want string
	}{
		{Location{}, ""},
		{Location{Country: "Singapore", City: "Singapore"}, "Singapore"},
		{Location{ASN: 7922}, "AS7922"},
		{Location{Country: "Japan", Org: "NTT"}, "Japan · NTT"},
	} {
		if got := c.l.String(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.l, got, c.want)
		}
	}
	if got := clean("Evil\r\nBcc: x@y‮\u0000 " + strings.Repeat("a", 100)); strings.ContainsAny(got, "\r\n‮\x00") || len([]rune(got)) > 80 {
		t.Fatalf("clean: %q", got)
	}
}

func TestCountry(t *testing.T) {
	r := newRig(t)
	if _, ok := r.svc.Country("8.8.8.8"); ok || r.svc.Ready() {
		t.Fatal("answered with nothing loaded")
	}
	r.on = true
	r.publish(t, EditionCountry, 2026, 12, pubUS, entry{"81.2.69.0/24", country("DE", "Germany")}, entry{"9.9.9.0/24", country("zz", "Bad code")})
	r.publish(t, EditionASN, 2026, 12, asnRec)
	if err := r.svc.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !r.svc.Ready() {
		t.Fatal("not ready after a download")
	}
	for addr, want := range map[string]string{
		"8.8.8.8": "US", "::ffff:8.8.8.8": "US", "81.2.69.1": "DE",
		"9.9.9.9": "", "1.1.1.1": "", "10.0.0.1": "", "127.0.0.1": "", "not an address": "",
	} {
		got, ok := r.svc.Country(addr)
		if got != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", addr, got, ok, want)
		}
	}
}
