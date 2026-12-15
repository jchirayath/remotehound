package api

import (
	"context"
	"time"

	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/integrity"
)

// maxLinkLife is the longest connect-link lifetime Settings accept
// (connect_token_ttl_seconds).
const maxLinkLife = 600 * time.Second

// signalForgedLink raises integrity.guac_link_forged (ADR-0018) for a connect
// link that opened with the Guacamole key and has not expired, yet this server
// run never minted it: whoever made it holds RH_GUAC_JSON_SECRET. The gate
// refuses it either way. A link minted just before a restart can still arrive
// in its lifetime after it, so links that could be one of those are not
// signaled: those expiring before StartedAt + the longest lifetime Settings
// allow (600 s, whatever the setting is now: it may have been longer before
// the restart) + 30 s.
func (s *Server) signalForgedLink(ctx context.Context, blob guac.AuthData, now time.Time) {
	expires := time.UnixMilli(blob.Expires)
	if !expires.After(now) {
		return // expired: an old link reused, not a forgery
	}
	if !expires.After(s.StartedAt.Add(maxLinkLife + 30*time.Second)) {
		return
	}
	var rec integrity.Recorder
	if s.Audit != nil {
		rec = s.Audit
	}
	integrity.Signal(ctx, rec, integrity.GuacLinkForged, "", map[string]any{"expires_at": expires.UTC().Format(time.RFC3339)})
}
