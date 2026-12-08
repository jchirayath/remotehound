// Package geo answers "where is this address?" from DB-IP's free Lite
// databases (CC BY 4.0), downloaded monthly by a background job once an
// admin turns it on in Settings, and read locally: no address is ever sent
// to a lookup service. Results are approximate and say so wherever they are
// shown, with DB-IP's attribution.
package geo

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/httpx"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/store"
)

// JobName is the background job that keeps the databases current.
const JobName = "geo-update"

// DefaultBaseURL is where DB-IP publishes the Lite databases, one file per
// edition and month: <base>/dbip-<edition>-<YYYY-MM>.mmdb.gz.
const DefaultBaseURL = "https://download.db-ip.com/free"

// Credit is the attribution DB-IP's licence asks for wherever results show.
const (
	Credit    = "IP location by DB-IP"
	CreditURL = "https://db-ip.com"
)

// Editions. "location" is the country edition, or the city edition when
// Settings ask for the city; "asn" is the network operator.
const (
	EditionCountry = "country-lite"
	EditionCity    = "city-lite"
	EditionASN     = "asn-lite"
)

// sizes: the largest file accepted per edition, unpacked (the December 2026
// files are ~8, ~130 and ~10 MB).
var sizes = map[string]int64{EditionCountry: 64 << 20, EditionCity: 512 << 20, EditionASN: 64 << 20}

// Location is what the databases say about one address. Fields are empty
// when unknown.
type Location struct {
	CountryCode string `json:"country_code,omitempty"`
	Country     string `json:"country,omitempty"`
	Region      string `json:"region,omitempty"`
	City        string `json:"city,omitempty"`
	ASN         uint32 `json:"asn,omitempty"`
	Org         string `json:"org,omitempty"`
}

// String: "San Jose, California, United States · AS7922 Comcast Cable", or
// "" when nothing is known.
func (l Location) String() string {
	var place []string
	for _, s := range []string{l.City, l.Region, l.Country} {
		if s != "" && (len(place) == 0 || place[len(place)-1] != s) {
			place = append(place, s)
		}
	}
	out := strings.Join(place, ", ")
	if l.ASN != 0 || l.Org != "" {
		net := strings.TrimSpace(l.Org)
		if l.ASN != 0 {
			net = strings.TrimSpace("AS" + strconv.FormatUint(uint64(l.ASN), 10) + " " + net)
		}
		if out != "" {
			out += " · "
		}
		out += net
	}
	return out
}

// Status is the state of the databases, for Settings.
type Status struct {
	Enabled bool `json:"enabled"`
	// State: off | waiting (on, nothing downloaded yet) | ready | stale
	// (the newest file is over 45 days old: downloads keep failing).
	State   string    `json:"state"`
	Files   []File    `json:"files"`
	Checked time.Time `json:"checked_at,omitzero"`
	Error   string    `json:"error,omitempty"` // the last download failure
}

// File is one loaded database.
type File struct {
	Edition string    `json:"edition"`
	Built   time.Time `json:"built_at"`
}

// Service keeps the databases and answers lookups. Lookups never block on a
// download: the job swaps a checked file in when it is complete.
type Service struct {
	Blobs *store.Blobs
	Audit *audit.Log
	HTTP  *httpx.Client
	// Wanted reports whether Settings turn location on, and with the city.
	Wanted  func() (on, city bool)
	BaseURL string
	Now     func() time.Time

	mu      sync.RWMutex
	loc     *opened // country or city edition
	asn     *opened
	checked time.Time
	lastErr string
	gen     uint64 // bumped when the location file in use changes
}

type opened struct {
	edition string
	db      *mmdb
	f       *os.File
}

// NewHTTP is the client downloads use: public addresses only (SSRF guard),
// long enough for the city edition.
func NewHTTP() *httpx.Client {
	return httpx.New(httpx.Options{Timeout: 10 * time.Minute, Retries: 1})
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Load opens the databases already on disk (at start), if location is on.
func (s *Service) Load() {
	if s == nil || s.Wanted == nil {
		return
	}
	on, city := s.Wanted()
	if !on {
		return
	}
	for _, ed := range []string{locEdition(city), EditionASN} {
		if o, err := s.openEdition(ed); err != nil {
			slog.Warn("geo: database unreadable; it is downloaded again", logx.Event("geo.load"), "edition", ed, logx.Err(err))
		} else if o != nil {
			s.swap(o)
		}
	}
}

func locEdition(city bool) string {
	if city {
		return EditionCity
	}
	return EditionCountry
}

func (s *Service) openEdition(ed string) (*opened, error) {
	f, err := s.Blobs.Open("geo", ed)
	if err != nil || f == nil {
		return nil, err
	}
	db, err := openChecked(f, ed)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &opened{edition: ed, db: db, f: f}, nil
}

// openChecked opens f as edition ed and checks it is that kind of database.
func openChecked(f *os.File, ed string) (*mmdb, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	db, err := openMMDB(f, fi.Size())
	if err != nil {
		return nil, err
	}
	want := map[string]string{EditionCountry: "country", EditionCity: "city", EditionASN: "asn"}[ed]
	if !strings.Contains(strings.ToLower(db.dbType), want) {
		return nil, fmt.Errorf("geo: %s file holds %q", ed, db.dbType)
	}
	return db, nil
}

// swap puts o in use and closes the file it replaces.
func (s *Service) swap(o *opened) {
	s.mu.Lock()
	slot := &s.loc
	if o.edition == EditionASN {
		slot = &s.asn
	}
	old := *slot
	*slot = o
	if slot == &s.loc {
		s.gen++
	}
	s.mu.Unlock()
	if old != nil {
		old.f.Close()
	}
}

func (s *Service) closeAll() {
	s.mu.Lock()
	l, a := s.loc, s.asn
	s.loc, s.asn = nil, nil
	if l != nil {
		s.gen++
	}
	s.mu.Unlock()
	for _, o := range []*opened{l, a} {
		if o != nil {
			o.f.Close()
		}
	}
}

// Lookup returns what is known about addr. ok is false when location is
// off, no database is loaded, or addr is not a public address.
func (s *Service) Lookup(addr string) (loc Location, ok bool) {
	if s == nil {
		return loc, false
	}
	a, err := netip.ParseAddr(strings.TrimSpace(addr))
	if err != nil || !httpx.PublicAddr(a.Unmap()) {
		return loc, false
	}
	if on, _ := s.wanted(); !on {
		return loc, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.loc != nil {
		if v, err := s.loc.db.lookup(a); err == nil {
			m, _ := v.(map[string]any)
			loc.CountryCode = str(m, "country", "iso_code")
			loc.Country = str(m, "country", "names", "en")
			loc.City = str(m, "city", "names", "en")
			if subs, _ := m["subdivisions"].([]any); len(subs) > 0 {
				sm, _ := subs[0].(map[string]any)
				loc.Region = str(sm, "names", "en")
			}
		}
	}
	if s.asn != nil {
		if v, err := s.asn.db.lookup(a); err == nil {
			m, _ := v.(map[string]any)
			if n, ok := m["autonomous_system_number"].(uint64); ok && n <= 1<<32-1 {
				loc.ASN = uint32(n)
			}
			loc.Org = clean(str(m, "autonomous_system_organization"))
		}
	}
	loc.Country, loc.Region, loc.City = clean(loc.Country), clean(loc.Region), clean(loc.City)
	if len(loc.CountryCode) != 2 {
		loc.CountryCode = ""
	}
	return loc, loc != Location{}
}

// Country is the ISO 3166-1 alpha-2 code of addr's country (country blocking,
// ADR-0014). ok is false when no database is loaded or the address is not
// public or not known: an unknown address is never blocked.
func (s *Service) Country(addr string) (code string, ok bool) {
	if s == nil {
		return "", false
	}
	a, err := netip.ParseAddr(strings.TrimSpace(addr))
	if err != nil || !httpx.PublicAddr(a.Unmap()) {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.loc == nil {
		return "", false
	}
	v, err := s.loc.db.lookup(a)
	if err != nil {
		return "", false
	}
	m, _ := v.(map[string]any)
	code = str(m, "country", "iso_code")
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return "", false
	}
	return code, true
}

// Ready reports whether a country (or city) database is loaded.
func (s *Service) Ready() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loc != nil
}

// Describe is Lookup as one line ("" when nothing is known).
func (s *Service) Describe(addr string) string {
	l, _ := s.Lookup(addr)
	return l.String()
}

func (s *Service) wanted() (bool, bool) {
	if s.Wanted == nil {
		return false, false
	}
	return s.Wanted()
}

// str follows keys through nested maps to a string.
func str(m map[string]any, keys ...string) string {
	var v any = m
	for _, k := range keys {
		mm, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = mm[k]
	}
	s, _ := v.(string)
	return s
}

// clean keeps a database string printable and short: it ends up in e-mail
// subjects and push messages.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80])
	}
	return s
}

// Status reports the databases for Settings.
func (s *Service) Status() Status {
	on, _ := s.wanted()
	st := Status{Enabled: on, State: "off", Files: []File{}}
	if !on {
		return st
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st.Checked, st.Error = s.checked, s.lastErr
	newest := time.Time{}
	for _, o := range []*opened{s.loc, s.asn} {
		if o == nil {
			continue
		}
		b := time.Unix(int64(o.db.buildEpoch), 0).UTC()
		st.Files = append(st.Files, File{Edition: o.edition, Built: b})
		if b.After(newest) {
			newest = b
		}
	}
	switch {
	case s.loc == nil:
		st.State = "waiting"
	case s.now().Sub(newest) > 45*24*time.Hour:
		st.State = "stale"
	default:
		st.State = "ready"
	}
	return st
}

// Update is the job: it downloads this month's file of each wanted edition
// when the one in use is older, falling back to last month's while this
// month's is not published yet. Off: files are closed (kept on disk).
func (s *Service) Update(ctx context.Context) error {
	on, city := s.wanted()
	if !on {
		s.closeAll()
		return nil
	}
	var switched *opened // Settings changed country ↔ city
	s.mu.Lock()
	if s.loc != nil && s.loc.edition != locEdition(city) {
		switched, s.loc = s.loc, nil
		s.gen++
	}
	s.mu.Unlock()
	if switched != nil {
		switched.f.Close()
	}
	var errs []error
	for _, ed := range []string{locEdition(city), EditionASN} {
		if err := s.updateEdition(ctx, ed); err != nil {
			errs = append(errs, err)
		}
	}
	err := errors.Join(errs...)
	s.mu.Lock()
	s.checked, s.lastErr = s.now(), ""
	if err != nil {
		s.lastErr = err.Error()
	}
	s.mu.Unlock()
	return err
}

func (s *Service) current(ed string) *opened {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, o := range []*opened{s.loc, s.asn} {
		if o != nil && o.edition == ed {
			return o
		}
	}
	return nil
}

func (s *Service) updateEdition(ctx context.Context, ed string) error {
	cur := s.current(ed)
	if cur == nil { // first run, or after a restart with the file on disk
		if o, err := s.openEdition(ed); err == nil && o != nil {
			s.swap(o)
			cur = o
		}
	}
	now := s.now().UTC()
	thisMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	have := time.Time{}
	if cur != nil {
		have = time.Unix(int64(cur.db.buildEpoch), 0).UTC()
	}
	if !have.Before(thisMonth) {
		return nil // this month's is in use
	}
	for _, m := range []time.Time{thisMonth, thisMonth.AddDate(0, -1, 0)} {
		if !have.Before(m) {
			return nil // last month's is in use and this month's is not out yet
		}
		err := s.download(ctx, ed, m)
		if errors.Is(err, errNotPublished) {
			continue
		}
		return err
	}
	return fmt.Errorf("geo: no %s file published for %s or the month before", ed, thisMonth.Format("2006-01"))
}

var errNotPublished = errors.New("not published")

func (s *Service) download(ctx context.Context, ed string, month time.Time) error {
	base := s.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	url := strings.TrimRight(base, "/") + "/dbip-" + ed + "-" + month.Format("2006-01") + ".mmdb.gz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("geo: download %s: %w", ed, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errNotPublished
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("geo: download %s: HTTP %d", ed, resp.StatusCode)
	}
	if resp.ContentLength > sizes[ed] {
		return fmt.Errorf("geo: %s download is %d bytes, over the limit", ed, resp.ContentLength)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return fmt.Errorf("geo: %s download is not gzip: %w", ed, err)
	}
	defer zr.Close()
	var built time.Time
	cur := s.current(ed)
	err = s.Blobs.PutFrom("geo", ed, zr, sizes[ed], func(f *os.File) error {
		db, err := openChecked(f, ed)
		if err != nil {
			return err
		}
		if ed != EditionASN && cur != nil {
			if err := checkShrink(cur.db, db); err != nil {
				return err
			}
		}
		built = time.Unix(int64(db.buildEpoch), 0).UTC()
		return nil
	})
	if err != nil {
		return fmt.Errorf("geo: %s file refused: %w", ed, err)
	}
	o, err := s.openEdition(ed)
	if err != nil || o == nil {
		return fmt.Errorf("geo: %s file stored but unreadable: %v", ed, err)
	}
	s.swap(o)
	slog.Info("geo: database updated", logx.Event("geo.update"), "edition", ed, "month", month.Format("2006-01"))
	if s.Audit != nil {
		s.Audit.Record(context.WithoutCancel(ctx), "geo.update", audit.Success, "geo:"+ed,
			map[string]any{"edition": ed, "month": month.Format("2006-01"), "built_at": built.Format(time.RFC3339)})
	}
	return nil
}
