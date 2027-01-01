package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/clientupdate"
	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/ids"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/model"
	"github.com/jchirayath/remotehound/internal/stepup"
	"github.com/jchirayath/remotehound/internal/tasks"
)

// Signed client updates (ADR-0013): the admin's own public keys and the signed
// versions they upload. The three settings themselves are in PATCH /settings.
// Nothing here reaches a device that is already enrolled except a file signed
// with a key it trusts, and the private key is never sent to the server.

// maxSignedUpload is the request size: clientsign accepts files up to 2 MiB.
const maxSignedUpload = 2<<20 + 1

// maxUpdateDevices bounds the device list; the counts cover every device.
const maxUpdateDevices = 500

type signedClientView struct {
	model.SignedClient
	Source  string `json:"source"`  // project | upload
	Offered bool   `json:"offered"` // the settings allow sending it
	Reason  string `json:"reason"`  // why not
}

type updateDeviceView struct {
	ID            string             `json:"id"`
	Name          string             `json:"name"`
	OS            string             `json:"os"`
	ClientVersion string             `json:"client_version"`
	TaskLevel     string             `json:"task_level"`
	State         clientupdate.State `json:"state"`
	Reason        string             `json:"reason"`
	OfferVersion  int                `json:"offer_version,omitempty"`
}

type clientUpdatesView struct {
	Offer        bool                       `json:"offer"`
	Kinds        string                     `json:"kinds"`
	Signer       string                     `json:"signer"`
	MinClient    int                        `json:"min_client"`
	MinWindows   int                        `json:"min_client_windows"`
	MaxKeys      int                        `json:"max_keys"`
	ProjectKeys  []model.ClientUpdateKey    `json:"project_keys"`
	ProjectError string                     `json:"project_error"`
	OwnKeys      []model.ClientUpdateKey    `json:"own_keys"`
	Versions     []signedClientView         `json:"versions"`
	Devices      []updateDeviceView         `json:"devices"`
	Counts       map[clientupdate.State]int `json:"counts"`
	ETag         string                     `json:"etag"` // of the settings: If-Match for the keys
}

func (s *Server) clientUpdates(a *authz.Actor) clientUpdatesView {
	var set model.Settings
	v := clientUpdatesView{Devices: []updateDeviceView{}, Versions: []signedClientView{}, Counts: map[clientupdate.State]int{}}
	s.Store.View(func(st *model.State) {
		set = st.Settings
		for _, d := range st.Devices {
			// The same devices the task can ever run on (tasks.Eligible).
			if d.Transport != model.TransportScript || d.InstallScope != "system" || (d.OS != "macos" && d.OS != "linux" && d.OS != "windows") ||
				!authz.Can(a, authz.DeviceRead, authz.Resource{GroupID: d.GroupID}) {
				continue
			}
			// Where the device stands is worth knowing before the offer is turned on.
			on := set
			on.ClientUpdatesOffer = true
			o, state, why := clientupdate.Offer(&on, d)
			if state == clientupdate.Ready {
				switch ok, reason := tasks.Eligible(d, tasks.Lookup("client.update"), &set); {
				case !ok:
					o, state, why = nil, clientupdate.NotOffered, reason
				case d.TaskEffective() != model.TaskLevelCatalog:
					o, state, why = nil, clientupdate.NotOffered, "at task level custom the device gets this server's own client"
				}
			}
			dv := updateDeviceView{ID: d.ID, Name: d.Name, OS: d.OS, ClientVersion: d.ClientVersion, TaskLevel: d.TaskEffective(), State: state, Reason: why}
			if o != nil {
				dv.OfferVersion = o.Version
			}
			v.Counts[state]++
			v.Devices = append(v.Devices, dv)
		}
	})
	sort.Slice(v.Devices, func(i, j int) bool {
		a, b := strings.ToLower(v.Devices[i].Name), strings.ToLower(v.Devices[j].Name)
		return a < b || (a == b && v.Devices[i].ID < v.Devices[j].ID)
	})
	v.Devices = v.Devices[:min(len(v.Devices), maxUpdateDevices)]
	v.Offer, v.Kinds, v.Signer, v.ETag = set.ClientUpdatesOffer, set.ClientKinds(), set.ClientSigner(), set.ETag()
	v.MinClient, v.MinWindows, v.MaxKeys = clientupdate.MinClient, clientupdate.MinWindowsClient, clientupdate.MaxKeys
	v.OwnKeys = nonNil(set.ClientUpdateKeys)
	keys, err := clientupdate.ProjectKeys()
	if v.ProjectKeys = keys; err != nil {
		v.ProjectError = err.Error()
	}
	for _, signer := range []string{model.ClientSignerProject, model.ClientSignerOwn} {
		x := set
		x.ClientUpdatesSigner = signer
		for _, c := range clientupdate.Versions(&x) {
			cv := signedClientView{SignedClient: c, Source: "upload"}
			if signer == model.ClientSignerProject {
				cv.Source = "project"
			}
			switch {
			case !set.ClientUpdatesOffer:
				cv.Reason = "signed updates are not offered"
			case set.ClientSigner() != signer:
				cv.Reason = "the settings choose another signer"
			case !clientupdate.KindOffered(&set, c.Kind):
				cv.Reason = "the settings do not offer this kind"
			case !slices.Contains(clientupdate.KeyIDs(&x), c.KeyID):
				cv.Reason = "signed with a key that is no longer in the list"
			default:
				cv.Offered = true
				if _, err := clientupdate.Load(&x, s.ClientFiles, &c); err != nil {
					cv.Offered, cv.Reason = false, "its file is missing or damaged: remove this version and upload it again"
				}
			}
			v.Versions = append(v.Versions, cv)
		}
	}
	return v
}

func (s *Server) getClientUpdates(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsRead) {
		return
	}
	writeJSON(w, http.StatusOK, s.clientUpdates(authz.ActorFrom(r.Context())), nil)
}

// putClientUpdateKeys replaces the admin's own public keys. New devices get
// them; enrolled ones keep theirs.
func (s *Server) putClientUpdateKeys(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsWrite) {
		return
	}
	etag, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var in struct {
		PublicKeys []string `json:"public_keys"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if len(in.PublicKeys) > clientupdate.MaxKeys {
		s.fail(w, r, apierr.Validation([]apierr.FieldError{{Pointer: "/public_keys", Code: "TOO_MANY", Detail: fmt.Sprintf("A device holds at most %d keys.", clientupdate.MaxKeys)}}))
		return
	}
	now, a := time.Now().UTC(), authz.ActorFrom(r.Context())
	keys := []model.ClientUpdateKey{}
	var fe []apierr.FieldError
	for i, line := range in.PublicKeys {
		k, err := clientupdate.ParseKey(line)
		switch ptr := "/public_keys/" + strconv.Itoa(i); {
		case err != nil:
			fe = append(fe, apierr.FieldError{Pointer: ptr, Code: "INVALID", Detail: "Not usable: " + err.Error() + "."})
		case slices.ContainsFunc(keys, func(o model.ClientUpdateKey) bool { return o.ID == k.ID }):
			fe = append(fe, apierr.FieldError{Pointer: ptr, Code: "DUPLICATE", Detail: "This key is in the list twice."})
		default:
			k.AddedAt, k.AddedBy = now, a.Email
			keys = append(keys, k)
		}
	}
	if len(fe) > 0 {
		s.fail(w, r, apierr.Validation(fe))
		return
	}
	check := func(x *model.Settings) error {
		if x.ETag() != etag {
			return apierr.Precondition()
		}
		if len(keys) == 0 && x.ClientSigner() == model.ClientSignerOwn {
			return apierr.Conflict(apierr.CodeClientUpdateState, "Updates signed with your own key are chosen, so at least one key is needed. Choose the project's releases first.")
		}
		return nil
	}
	s.Store.View(func(st *model.State) { err = check(&st.Settings) })
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActClientUpdates) {
		return
	}
	var before []string
	err = s.Store.Update(func(st *model.State) error {
		x := &st.Settings
		if err := check(x); err != nil {
			return err
		}
		for _, o := range x.ClientUpdateKeys {
			before = append(before, o.ID)
			if i := slices.IndexFunc(keys, func(k model.ClientUpdateKey) bool { return k.ID == o.ID }); i >= 0 {
				keys[i].AddedAt, keys[i].AddedBy = o.AddedAt, o.AddedBy
			}
		}
		x.ClientUpdateKeys = keys
		x.Touch(now)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	after := []string{}
	for _, k := range keys {
		after = append(after, k.ID)
	}
	s.Audit.Record(r.Context(), "client_update.keys", audit.Success, "settings",
		map[string]any{"before": strings.Join(before, ","), "after": strings.Join(after, ",")})
	writeJSON(w, http.StatusOK, s.clientUpdates(a), nil)
}

// newPart checks that got brings a client version that is not here yet (ADR-0024):
// each part, the Mac/Linux one and the Windows one, is compared on its own. A
// part already here must be the same bytes (client-sign keeps an unchanged part
// as it was signed); a number is signed once.
func newPart(have []model.SignedClient, got *model.SignedClient) error {
	newUnix, newWin := true, got.Windows != nil
	for _, o := range have {
		if o.Version == got.Version {
			if o.ManifestSHA256 != got.ManifestSHA256 {
				return apierr.Conflict(apierr.CodeClientUpdateState, fmt.Sprintf("Client v%d is already here, signed differently. A version number is signed once: raise it and sign again.", got.Version))
			}
			newUnix = false
		}
		if got.Windows != nil && o.Windows != nil && o.Windows.Version == got.Windows.Version {
			if o.Windows.ManifestSHA256 != got.Windows.ManifestSHA256 {
				return apierr.Conflict(apierr.CodeClientUpdateState, fmt.Sprintf("Windows client v%d is already here, signed differently. A version number is signed once: raise it and sign again.", got.Windows.Version))
			}
			newWin = false
		}
	}
	if !newUnix && !newWin {
		return apierr.Conflict(apierr.CodeClientUpdateState, fmt.Sprintf("Client v%d is already here, and the file has no new Windows client either. Raise a version number and sign again.", got.Version))
	}
	return nil
}

// uploadSignedClient stores a file made by `remotehound client-sign`, if it is
// signed with one of the admin's own keys.
func (s *Server) uploadSignedClient(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsWrite) {
		return
	}
	var raw json.RawMessage
	if err := decodeLimit(r, &raw, maxSignedUpload); err != nil {
		s.fail(w, r, err)
		return
	}
	var v model.SignedClient
	check := func(x *model.Settings) error {
		if len(x.ClientUpdateKeys) == 0 {
			return apierr.Conflict(apierr.CodeClientUpdateState, "Add the public keys of your signing keys first.")
		}
		got, _, err := clientupdate.Check(raw, clientupdate.OwnKeys(x))
		if err != nil {
			return apierr.Validation([]apierr.FieldError{{Pointer: "/", Code: "INVALID", Detail: "The file was not accepted: " + err.Error() + "."}})
		}
		if err := newPart(x.SignedClients, &got); err != nil {
			return err
		}
		if len(x.SignedClients) >= clientupdate.MaxVersions {
			return apierr.Conflict(apierr.CodeClientUpdateState, fmt.Sprintf("At most %d versions are kept. Remove one first.", clientupdate.MaxVersions))
		}
		v = got
		return nil
	}
	var set model.Settings
	s.Store.View(func(st *model.State) { set = st.Settings })
	if err := check(&set); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.stepUp(w, r, stepup.ActClientUpdates) {
		return
	}
	a, id := authz.ActorFrom(r.Context()), ids.New("sgc")
	if err := s.ClientFiles.Put(clientupdate.BlobNS, id, raw); err != nil {
		s.fail(w, r, apierr.Internal(err))
		return
	}
	err := s.Store.Update(func(st *model.State) error {
		if err := check(&st.Settings); err != nil { // the keys may have changed meanwhile
			return err
		}
		v.ID, v.UploadedAt, v.UploadedBy = id, time.Now().UTC(), a.Email
		st.Settings.SignedClients = append(slices.Clone(st.Settings.SignedClients), v)
		return nil
	})
	if err != nil {
		s.dropSignedFile(r, id)
		s.fail(w, r, err)
		return
	}
	s.Audit.Record(r.Context(), "client_update.upload", audit.Success, "signed_client:"+id,
		map[string]any{"client_version": v.Version, "kind": v.Kind, "manifest": clientupdate.AuditHash(&v), "key_id": v.KeyID, "trust": strings.Join(v.TrustIDs, ",")})
	writeJSON(w, http.StatusCreated, s.clientUpdates(a), nil)
}

func (s *Server) deleteSignedClient(w http.ResponseWriter, r *http.Request) {
	if !s.can(w, r, authz.SettingsWrite) {
		return
	}
	id := r.PathValue("id")
	var gone model.SignedClient
	find := func(x *model.Settings) int {
		return slices.IndexFunc(x.SignedClients, func(o model.SignedClient) bool { return o.ID == id })
	}
	missing := apierr.NotFound(apierr.CodeNotFound, "No uploaded client version with that ID.")
	found := false
	s.Store.View(func(st *model.State) { found = find(&st.Settings) >= 0 })
	if !found {
		s.fail(w, r, missing)
		return
	}
	if !s.stepUp(w, r, stepup.ActClientUpdates) {
		return
	}
	err := s.Store.Update(func(st *model.State) error {
		i := find(&st.Settings)
		if i < 0 {
			return missing
		}
		gone = st.Settings.SignedClients[i]
		st.Settings.SignedClients = slices.Delete(slices.Clone(st.Settings.SignedClients), i, i+1)
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.dropSignedFile(r, id)
	s.Audit.Record(r.Context(), "client_update.delete", audit.Success, "signed_client:"+id,
		map[string]any{"client_version": gone.Version, "manifest": clientupdate.AuditHash(&gone)})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) dropSignedFile(r *http.Request, id string) {
	if err := s.ClientFiles.Delete(clientupdate.BlobNS, id); err != nil {
		logx.L().WarnContext(r.Context(), "Signed client file not removed", logx.Event("client_update.delete"), logx.Err(err))
	}
}
