package store

// @feature:devices

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/metrics"
	"github.com/jchirayath/remotehound/internal/model"
)

func TestUpdateIsTransactional(t *testing.T) {
	s, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Update(func(st *model.State) error { st.Groups["grp_a"] = &model.Group{Name: "A"}; return nil })
	boom := errors.New("boom")
	err = s.Update(func(st *model.State) error {
		st.Groups["grp_b"] = &model.Group{Name: "B"}
		delete(st.Groups, "grp_a")
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("error not returned: %v", err)
	}
	s.View(func(st *model.State) {
		if _, ok := st.Groups["grp_a"]; !ok {
			t.Error("rolled-back delete applied")
		}
		if _, ok := st.Groups["grp_b"]; ok {
			t.Error("rolled-back insert applied")
		}
	})
}

// ErrNoChange: nothing is written or applied, and Update returns nil.
func TestUpdateNoChangeDoesNotWrite(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	err = s.Update(func(st *model.State) error {
		st.Groups["grp_a"] = &model.Group{Name: "A"}
		return fmt.Errorf("wrapped: %w", ErrNoChange)
	})
	if err != nil {
		t.Fatalf("ErrNoChange returned: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("state written: %v", err)
	}
	s.View(func(st *model.State) {
		if _, ok := st.Groups["grp_a"]; ok {
			t.Error("a no-change update was applied")
		}
	})
}

func TestPersistsAndReloads(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, nil)
	_ = s.Update(func(st *model.State) error { st.Groups["grp_a"] = &model.Group{Name: "A"}; return nil })
	s2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	s2.View(func(st *model.State) {
		if st.Groups["grp_a"] == nil || st.Groups["grp_a"].Name != "A" {
			t.Fatal("not persisted")
		}
	})
}

// Self-healing: a corrupt state.json falls back to the last good backup.
func TestCorruptStateFallsBackToBackup(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, nil)
	_ = s.Update(func(st *model.State) error { st.Groups["grp_a"] = &model.Group{Name: "A"}; return nil })
	_ = s.Update(func(st *model.State) error { st.Groups["grp_b"] = &model.Group{Name: "B"}; return nil })
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s2.RecoveredFrom() != "state.json.bak" {
		t.Fatalf("recovered from %q", s2.RecoveredFrom())
	}
	s2.View(func(st *model.State) {
		if st.Groups["grp_a"] == nil {
			t.Fatal("backup content missing")
		}
	})
}

func TestRefusesToStartEmptyOverUnreadableData(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "state.json"), []byte("garbage"), 0o600)
	if _, err := Open(dir, nil); err == nil {
		t.Fatal("started with empty state over unreadable data")
	}
}

func TestPage(t *testing.T) {
	ids := []string{"a", "b", "c", "d", "e"}
	p, next, err := Page(ids, 2, "")
	if err != nil || len(p) != 2 || next != "b" {
		t.Fatalf("page1 %v %q %v", p, next, err)
	}
	p, next, err = Page(ids, 2, next)
	if err != nil || p[0] != "c" || next != "d" {
		t.Fatalf("page2 %v %q %v", p, next, err)
	}
	p, next, err = Page(ids, 2, next)
	if err != nil || len(p) != 1 || next != "" {
		t.Fatalf("page3 %v %q %v", p, next, err)
	}
}

// PageOf pages items exactly as Page pages their IDs, and the size limits.
func TestPageOfMatchesPage(t *testing.T) {
	type item struct{ id string }
	var items []item
	var ids []string
	for i := range 230 {
		id := fmt.Sprintf("x%03d", i)
		items, ids = append(items, item{id}), append(ids, id)
	}
	idOf := func(it item) string { return it.id }
	for _, size := range []int{-1, 0, 1, 2, 50, 200, 201, 500} {
		for _, tok := range []string{"", "x000", "x001", "x228", "x229"} {
			want, wantNext, werr := Page(ids, size, tok)
			got, next, err := PageOf(items, idOf, size, tok)
			if err != nil || werr != nil || next != wantNext || len(got) != len(want) {
				t.Fatalf("size %d tok %q: %d items next %q %v, want %d next %q %v", size, tok, len(got), next, err, len(want), wantNext, werr)
			}
			for i := range got {
				if got[i].id != want[i] {
					t.Fatalf("size %d tok %q: item %d = %q, want %q", size, tok, i, got[i].id, want[i])
				}
			}
		}
	}
	if p, next, _ := PageOf(items, idOf, 500, ""); len(p) != 200 || next != "x199" {
		t.Fatalf("size capped at 200: %d %q", len(p), next)
	}
	if p, next, _ := PageOf(items, idOf, 0, "x199"); len(p) != 30 || p[0].id != "x200" || next != "" {
		t.Fatalf("default size, last page: %d %q", len(p), next)
	}
	if p, next, _ := PageOf(items, idOf, -1, ""); len(p) != 50 || next != "x049" {
		t.Fatalf("default size 50: %d %q", len(p), next)
	}
	if p, next, err := PageOf([]item(nil), idOf, 2, ""); err != nil || len(p) != 0 || next != "" {
		t.Fatalf("empty: %v %q %v", p, next, err)
	}
}

// An unknown or expired token (its item was removed or filtered out) is a 400
// BAD_PAGE_TOKEN, never a silent restart at the first page: the client would
// show the first page's rows twice.
func TestPageOfRefusesUnknownToken(t *testing.T) {
	ids := []string{"a", "b", "c"}
	for _, tok := range []string{"unknown", "z"} {
		p, next, err := Page(ids, 2, tok)
		e := apierr.As(err)
		if err == nil || e.Status != 400 || e.Code != apierr.CodeBadPageToken || p != nil || next != "" {
			t.Fatalf("token %q: %v %q %v", tok, p, next, err)
		}
	}
	if _, _, err := Page(nil, 2, "a"); apierr.As(err).Code != apierr.CodeBadPageToken {
		t.Fatalf("empty list with a token: %v", err)
	}
}

func TestSnapshotKeepsSeven(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, nil)
	for i := 0; i < 9; i++ {
		_ = os.WriteFile(filepath.Join(dir, "snapshots", "state-2026010"+string(rune('1'+i))+"T000000Z.json"), []byte("{}"), 0o600)
	}
	if _, err := s.Snapshot(); err != nil {
		t.Fatal(err)
	}
	m, _ := filepath.Glob(filepath.Join(dir, "snapshots", "*.json"))
	if len(m) != 7 {
		t.Fatalf("kept %d snapshots", len(m))
	}
}

// Copies an operator puts beside the snapshots (names that sort after the
// dates) neither push the daily ones out nor are deleted, and recovery never
// prefers them.
func TestSnapshotsIgnoreForeignNames(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	foreign := []string{"state-.json", "state-2b855e9.json", "state-20261399T000000Z.json", "state-99999999T999999Z.json"}
	for i := range 7 {
		foreign = append(foreign, "state-before-"+string(rune('a'+i))+".json")
	}
	for _, f := range foreign {
		if err := os.WriteFile(filepath.Join(dir, "snapshots", f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	name, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(name); err != nil {
		t.Fatalf("the new snapshot was deleted: %v", err)
	}
	for _, f := range foreign {
		if _, err := os.Stat(filepath.Join(dir, "snapshots", f)); err != nil {
			t.Errorf("a file that is not a snapshot was deleted: %v", err)
		}
	}
	for _, f := range []string{"state.json", "state.json.bak"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("{broken"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s2.RecoveredFrom() != filepath.Base(name) {
		t.Fatalf("recovered from %q, want %q", s2.RecoveredFrom(), filepath.Base(name))
	}
}

// RDP certificate checking left the service options: ignore-cert=false
// becomes the device's verify override, any ignore-cert option is dropped.
func TestMigrateMovesIgnoreCertOutOfOptions(t *testing.T) {
	st := model.NewState()
	st.Devices["dev_a"] = &model.Device{Services: []model.Service{{Kind: "rdp", Options: map[string]string{"ignore-cert": "false", "security": "nla"}}}}
	st.Devices["dev_b"] = &model.Device{Services: []model.Service{{Kind: "rdp", Options: map[string]string{"ignore-cert": "true"}}}}
	for i, v := range []string{"", "False", "0", "yes"} { // guacd read these as its default, false: checked
		id := "dev_c" + string(rune('0'+i))
		st.Devices[id] = &model.Device{Services: []model.Service{{Kind: "rdp", Options: map[string]string{"ignore-cert": v}}}}
		defer func(id, v string) {
			if svc := st.Devices[id].Services[0]; svc.CertMode != model.RDPCertVerify || len(svc.Options) != 0 {
				t.Errorf("ignore-cert %q: %+v", v, svc)
			}
		}(id, v)
	}
	if err := migrate(st); err != nil {
		t.Fatal(err)
	}
	a, b := st.Devices["dev_a"].Services[0], st.Devices["dev_b"].Services[0]
	if a.CertMode != model.RDPCertVerify || a.Options["ignore-cert"] != "" || a.Options["security"] != "nla" {
		t.Fatalf("a: %+v", a)
	}
	if b.CertMode != "" || len(b.Options) != 0 {
		t.Fatalf("b: %+v", b)
	}
}

func TestPersistFailureIsCounted(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	dir := t.TempDir()
	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	before := metrics.Default.Value("remotehound_store_persist_failures_total")
	err = s.Update(func(st *model.State) error { st.Groups["grp_a"] = &model.Group{Name: "A"}; return nil })
	if err == nil {
		t.Fatal("write into a read-only directory succeeded")
	}
	if got := metrics.Default.Value("remotehound_store_persist_failures_total"); got != before+1 {
		t.Fatalf("persist failures counter = %v, want %v", got, before+1)
	}
	s.View(func(st *model.State) {
		if _, ok := st.Groups["grp_a"]; ok {
			t.Error("failed write applied to the in-memory state")
		}
	})
}
