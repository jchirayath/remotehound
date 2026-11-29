package api

import (
	"net/http"
	"sort"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
)

// Automatic bans (ADR-0006). Bans are not scoped to a group (they are source
// addresses, not devices), so listing and lifting them is for admins
// (firewall.write); everyone else gets 403.

type banView struct {
	ID        string    `json:"id"`
	Addr      string    `json:"addr"`
	Reason    string    `json:"reason"`
	Counts    string    `json:"counts"`
	Offences  int       `json:"offences"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// listBans: GET /api/v1/firewall/bans — the bans in force now.
func (s *Server) listBans(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallWrite) {
		return
	}
	now := time.Now().UTC()
	var out []banView
	s.Store.View(func(st *model.State) {
		for _, b := range st.FirewallBans {
			if b.Active(now) {
				out = append(out, banView{ID: b.ID, Addr: b.Addr, Reason: b.Reason, Counts: b.Counts, Offences: b.Offences, CreatedAt: b.CreatedAt, ExpiresAt: b.ExpiresAt})
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	writeJSON(w, http.StatusOK, nonNil(out), &meta{Total: len(out)})
}

// unban: DELETE /api/v1/firewall/bans/{id} — lift a ban now and forget the
// address's offences (an admin decided it is not hostile).
func (s *Server) unban(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.FirewallWrite) {
		return
	}
	id := r.PathValue("id")
	var b model.FirewallBan
	err := s.Store.Update(func(st *model.State) error {
		rec, ok := st.FirewallBans[id]
		if !ok {
			return apierr.NotFound(apierr.CodeFirewallEntry, "No ban with that ID.")
		}
		b = *rec
		delete(st.FirewallBans, id)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "firewall.unban", audit.Success, "firewall_ban:"+id,
		map[string]any{"addr": b.Addr, "reason": b.Reason, "was_active": b.Active(time.Now())})
	s.kickFirewall(r)
	w.WriteHeader(http.StatusNoContent)
}
