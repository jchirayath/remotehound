package api

import (
	"net/http"
	"strings"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/validate"
	"github.com/jchirayath/remotehound/internal/enroll"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/stepup"
)

// Provisioning codes (ADR-0011): reusable enrollment codes for build scripts.
// Admins only (provisioning.manage); creating and revoking need step-up. The
// code is returned exactly once, in the create answer.

func (s *Server) listProvisioning(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.ProvisioningManage) {
		return
	}
	out := s.Enroll.ListProvisions(authz.ActorFrom(r.Context()))
	writeJSON(w, http.StatusOK, nonNil(out), &meta{Total: len(out)})
}

func (s *Server) createProvisioning(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.ProvisioningManage) {
		return
	}
	var in struct {
		Label   string `json:"label"`
		GroupID string `json:"group_id"`
		OS      string `json:"os"`
		MaxUses *int   `json:"max_uses"`
		TTLDays *int   `json:"ttl_days"`
		TaskCap string `json:"task_cap"`
		Replace bool   `json:"replace"`
		// KeepNewest: absent or null = off; else the pool size (1–100).
		KeepNewest *int `json:"keep_newest"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	in.Label = strings.TrimSpace(in.Label)
	var v validate.Collector
	// The label reaches e-mails and device pages: the strict name rule (64).
	v.Name("/label", in.Label)
	v.ID("/group_id", in.GroupID, "grp")
	if in.OS == "" {
		v.Add("/os", "REQUIRED", "Choose the machine type: macOS, Linux or Windows.")
	} else {
		v.OneOf("/os", in.OS, "macos", "linux", "windows")
	}
	pin := enroll.ProvisionInput{Label: in.Label, GroupID: in.GroupID, OS: in.OS, TaskCap: in.TaskCap, Replace: in.Replace}
	if in.MaxUses != nil {
		v.Range("/max_uses", *in.MaxUses, 1, enroll.ProvisionMaxUses)
		pin.MaxUses = *in.MaxUses
	}
	if in.TTLDays != nil {
		v.Range("/ttl_days", *in.TTLDays, 1, enroll.ProvisionMaxDays)
		pin.TTLDays = *in.TTLDays
	}
	if in.KeepNewest != nil {
		v.Range("/keep_newest", *in.KeepNewest, 1, enroll.ProvisionMaxKeep)
		pin.KeepNewest = *in.KeepNewest
	}
	// custom is refused, not lowered: a reusable code must not be able to ask
	// for scripts as root (ADR-0011).
	v.OneOf("/task_cap", in.TaskCap, "", model.TaskLevelOff, model.TaskLevelCatalog)
	if err := v.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	a := authz.ActorFrom(r.Context())
	if err := s.Enroll.CheckProvision(a, pin); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActProvisioningCreate) {
		return
	}
	out, err := s.Enroll.CreateProvision(r.Context(), a, pin)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, out, nil) // no-store: carries the code
}

func (s *Server) revokeProvisioning(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.ProvisioningManage) {
		return
	}
	id := r.PathValue("id")
	if !s.Enroll.ProvisionExists(id) {
		s.fail(w, r, apierr.NotFound(apierr.CodeNotFound, "No provisioning code with that ID."))
		return
	}
	if !s.stepUp(w, r, stepup.ActProvisioningRevoke) {
		return
	}
	if err := s.Enroll.RevokeProvision(r.Context(), authz.ActorFrom(r.Context()), id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
