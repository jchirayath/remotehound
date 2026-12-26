package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jchirayath/remotehound/internal/core/apierr"
	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/core/logx"
	"github.com/jchirayath/remotehound/internal/core/store"
	"github.com/jchirayath/remotehound/internal/device"
	"github.com/jchirayath/remotehound/internal/guac"
	"github.com/jchirayath/remotehound/internal/model"
)

// guacGate binds Guacamole to the RemoteHound user in front of the proxy (see
// guac.Sessions): a connect blob is redeemed only by the user it was minted
// for and creates one Guacamole session; a Guacamole token is accepted only
// from the user it was issued to.
func (s *Server) guacGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.GuacSessions == nil {
			next.ServeHTTP(w, r)
			return
		}
		a := authz.ActorFrom(r.Context())
		now := time.Now()
		owner := guac.Owner{UserID: a.UserID}
		if sess := sessionFrom(r.Context()); sess != nil {
			owner.SID, owner.Gen, owner.IssuedAt = sess.SID, sess.Gen, sess.IssuedAt
		}
		if guac.AmbiguousStreamPath(r, s.GuacPath) {
			// Fail closed: a stream spelled any other way could be served
			// by Guacamole without the transfer being audited.
			s.guacDenied(w, r, guac.ErrStreamPath)
			return
		}
		if r.Header.Get("Content-Type") == "" && guac.IsStreamUpload(r, s.GuacPath) {
			// A file-upload chunk (an untyped Blob from Guacamole's app): its
			// bytes are the file, never form fields. Typed explicitly, so
			// Guacamole reads it as nothing else; its ?token= is checked below.
			r.Header.Set("Content-Type", "application/octet-stream")
		}
		form, err := formOf(r)
		if errors.Is(err, errBodyType) {
			// Fail closed: a body we cannot read for a token= field is refused
			// rather than forwarded for Guacamole to read differently.
			s.Audit.Record(r.Context(), "session.guacamole_denied", audit.Denied, "", map[string]any{"reason": "unsupported body type"})
			s.fail(w, r, apierr.New(http.StatusUnsupportedMediaType, apierr.CodeValidation, "This request type is not accepted by the remote session proxy."))
			return
		}
		if err != nil {
			s.fail(w, r, apierr.BadRequest(apierr.CodeValidation, "Unreadable request body."))
			return
		}
		if guac.AmbiguousTokensPath(r) {
			s.guacDenied(w, r, guac.ErrBadBlob)
			return
		}
		tokensCall := guac.IsTokensLogin(r)
		// On the login call Guacamole reads data= from the query and the body
		// alike. Accept it there in the body only, exactly once, so the value
		// redeemed here is the one Guacamole sees, and the re-auth branch below
		// never carries one. Elsewhere data= is inert (only /api/tokens
		// authenticates) and the connect link itself is GET /guacamole/?data=…,
		// whose page then posts the blob to /api/tokens in a form body.
		if tokensCall && (r.URL.Query().Has("data") || len(form["data"]) > 1) {
			s.guacDenied(w, r, guac.ErrBadBlob)
			return
		}
		if data := form.Get("data"); tokensCall && data != "" {
			// A login with a connect blob: any token sent along is the browser's
			// stale one (Guacamole's app always sends it). The gate removes it
			// itself, from header, query and body, so only the blob counts.
			dropTokens(r, form, func(string) bool { return true })
			// Checked against the device as it is now: a link minted before the
			// device was quarantined (ADR-0015), or before it moved out of the
			// person's groups.
			blob, berr := guac.Open(s.GuacSessions.Key, data)
			checked := berr == nil && s.Devices != nil
			if checked {
				if err := s.Devices.BlobAllowed(blob, a); err != nil {
					if errors.Is(err, guac.ErrBadBlob) { // not minted by this server run, or its session is gone
						if errors.Is(err, device.ErrNotMinted) {
							s.signalForgedLink(r.Context(), blob, now)
						}
						s.guacDenied(w, r, err)
						return
					}
					reason := "refused"
					var ae *apierr.Error
					if errors.As(err, &ae) {
						reason = ae.Code
					}
					s.Audit.Record(r.Context(), "session.guacamole_denied", audit.Denied, "", map[string]any{"reason": reason})
					s.fail(w, r, err)
					return
				}
			}
			cached, err := s.GuacSessions.Redeem(a.UserID, a.Email, data, now)
			if err != nil {
				s.guacDenied(w, r, err)
				return
			}
			if cached != nil {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				_, _ = w.Write(cached)
				return
			}
			c := captureFrom(r, next)
			tok := authToken(c.status, c.buf.Bytes())
			if tok != "" && !s.GuacSessions.Redeemed(r.Context(), owner, data, tok, c.buf.Bytes(), now) {
				s.guacDenied(w, r, guac.ErrBlobUsed) // revoked while in flight: the new session was ended
				return
			}
			if tok == "" {
				s.GuacSessions.Redeemed(r.Context(), owner, data, "", nil, now)
			} else if checked {
				// Signed in: an admin's "connect anyway" in it may now admit its
				// one connection at the tunnel (ADR-0015).
				s.Devices.OverrideRedeemed(blob)
			}
			c.writeTo(w)
			return
		}
		toks := guacTokens(r, form)
		if stale := s.GuacSessions.Stale(toks); len(stale) > 0 {
			// A token this process does not track (issued before a restart, or
			// revoked) is what a browser tab left open sends while it polls. Strip
			// it and forward the request unauthenticated: Guacamole answers as for
			// an expired session and its app stops. A token in the path cannot be
			// stripped; it stays and is refused below. Another user's token is
			// not stale and is refused (and audited) by Allow.
			dropTokens(r, form, func(t string) bool { return stale[t] })
			logx.L().InfoContext(r.Context(), "Stale Guacamole token removed", logx.Event("guacamole.stale_token"),
				slog.Int("app.count", len(stale)))
			toks = guacTokens(r, form)
		}
		if r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/api/session") && len(toks) == 1 &&
			s.GuacSessions.KeepOlder(a.UserID, owner.SID, toks[0], now) {
			logx.L().InfoContext(r.Context(), "Older Guacamole session kept", logx.Event("guacamole.session_kept"))
			w.WriteHeader(http.StatusNoContent) // what Guacamole answers; its app ignores it
			return
		}
		gen, err := s.GuacSessions.Allow(a.UserID, toks, now) // tokens and generation checked together
		if err != nil {
			s.guacDenied(w, r, err)
			return
		}
		if tokensCall {
			// Re-authentication: bind the answer only when the request's own
			// token(s) were approved for this user and are still theirs at the
			// same generation; any other login (no token, no data) yields a
			// token nobody may use.
			c := captureFrom(r, next)
			if tok := authToken(c.status, c.buf.Bytes()); tok != "" && (len(toks) == 0 || !s.GuacSessions.Bind(r.Context(), tok, owner, gen, toks, now)) {
				if len(toks) == 0 {
					s.GuacSessions.Discard(r.Context(), tok)
				}
				s.guacDenied(w, r, guac.ErrUnknownToken)
				return
			}
			c.writeTo(w)
			return
		}
		// A WebSocket tunnel (the remote desktop itself) holds this request for
		// as long as it is open: while it is, the session is in use and the
		// expiry job does not end it for being idle.
		if len(toks) > 0 && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			closed := s.GuacSessions.TunnelOpened(toks)
			defer closed()
		}
		if tr, ok := guac.StreamTransfer(r, s.GuacPath); ok && len(toks) > 0 {
			s.guacTransfer(w, r, next, tr, toks[0])
			return
		}
		next.ServeHTTP(w, r)
	})
}

// fileNameFor: how long a transferred file's name stays readable in the
// audit log, then a keyed hash that still links the same name.
const fileNameFor = 90 * 24 * time.Hour

// guacTransfer forwards a file moved inside a remote session (Guacamole's
// stream resource, which every upload and download of its web app goes
// through) and audits it as session.file_transfer: a download once it has
// been served, with its size; an upload when it starts and when it ends,
// with its totals (Guacamole sends a file in 4 MiB chunks, the last one
// shorter, and says nothing of its size; see guac.UploadChunk). The token was
// checked by Allow, so the person is the actor; the device is the one whose
// session the token's connect link was for, when RemoteHound knows it.
//
// The record is written in a defer, so a download the client abandons (the
// reverse proxy then aborts the handler with a panic, which is passed on) is
// still recorded: failure, aborted true, with the bytes sent so far. A
// failed request that moved no data is recorded at most once per token and
// stream a minute.
func (s *Server) guacTransfer(w http.ResponseWriter, r *http.Request, next http.Handler, tr guac.Transfer, tok string) {
	cw := &countingWriter{ResponseWriter: w}
	body := &countingBody{ReadCloser: r.Body}
	if r.Body != nil {
		r.Body = body
	}
	defer func() {
		rec := recover()
		s.recordTransfer(r, tr, tok, cw, body.n.Load(), rec != nil || r.Context().Err() != nil || body.broken.Load())
		if rec != nil {
			panic(rec)
		}
	}()
	next.ServeHTTP(cw, r)
}

// xferFailedEvery: failure records per token and stream.
const xferFailedEvery = time.Minute

// transferAttrs: what every file-transfer record says of its stream. The
// file name is the one in the URL, which the client chose (Guacamole's
// `file` instruction is inside the WebSocket tunnel, which the gate passes
// through unread).
func transferAttrs(tr guac.Transfer) map[string]any {
	return map[string]any{"direction": tr.Direction, "file_name": audit.RedactAfter(truncate(tr.Name, 255), fileNameFor),
		"file_name_source": "client", "stream": tr.Index}
}

// uploadTotals adds an upload's totals to its record.
func uploadTotals(attrs map[string]any, u *guac.UploadTotals) {
	attrs["chunks"], attrs["bytes"], attrs["complete"], attrs["reason"] = int64(u.Chunks), u.Bytes, u.Complete, u.Reason
}

func (s *Server) recordTransfer(r *http.Request, tr guac.Transfer, tok string, cw *countingWriter, sent int64, aborted bool) {
	status := cw.status
	if status == 0 && !aborted {
		status = http.StatusOK
	}
	failed := aborted || status >= 300
	now := time.Now()
	resource, sessionID := "", ""
	if dev, sess := s.transferSession(s.GuacSessions.Connections(tok)); dev != "" {
		resource, sessionID = "device:"+dev, sess
	}
	record := func(outcome string, attrs map[string]any) {
		if sessionID != "" {
			attrs["session_id"] = sessionID
		}
		s.Audit.Record(r.Context(), "session.file_transfer", outcome, resource, attrs)
	}
	attrs := transferAttrs(tr)
	var end *guac.UploadTotals
	if tr.Direction == guac.Upload {
		// An upload: a record when it starts (its first chunk that worked,
		// or a chunk that failed) and one with its totals when it ends;
		// both in one when it fits in a single chunk.
		step := s.GuacSessions.UploadChunk(tok, tr, sent, now, !failed)
		for i := range step.Closed { // others on the token that ended unseen
			u := &step.Closed[i]
			a := transferAttrs(u.Transfer)
			a["part"] = "end"
			uploadTotals(a, u)
			record(audit.Success, a)
		}
		end = step.End
		if !step.Start {
			if end != nil {
				attrs["part"] = "end"
				uploadTotals(attrs, end)
				record(audit.Success, attrs)
			}
			return
		}
		switch {
		case end != nil:
			attrs["part"] = "whole"
			if failed {
				attrs["part"] = "end"
			}
			uploadTotals(attrs, end)
		case !failed:
			attrs["part"] = "start"
		}
	}
	// Only failures that moved no file data are throttled: a download that
	// was answered with the file (status < 300) and sent bytes, aborted or
	// not, is always recorded; an error page's body is not file data; an
	// upload that a failed chunk ended had moved its earlier chunks; an
	// upload chunk the client abandoned after bytes were forwarded moved
	// them (the error status on an aborted request is the proxy's own).
	// Throttled: uploads that forwarded nothing, or that Guacamole answered
	// with an error.
	movedData := (tr.Direction == guac.Download && status < 300 && cw.n > 0) || (end != nil && end.Bytes > 0) ||
		(tr.Direction == guac.Upload && sent > 0 && (aborted || status < 300))
	if tr.Direction == guac.Upload && failed {
		attrs["bytes_sent"] = sent
	}
	if failed && !movedData {
		key := tok + "\x00" + tr.Direction + "\x00" + tr.Tunnel + "\x00" + strconv.Itoa(tr.Index) + "\x00" + tr.Name
		ok, held := s.xferFailed.Allow(key, now, xferFailedEvery, 4096)
		if !ok {
			return
		}
		if held > 0 {
			attrs["held_back"] = held
		}
	}
	if tr.Direction == guac.Download && (!failed || aborted) {
		attrs["bytes"] = cw.n
	}
	if aborted {
		attrs["aborted"] = true
	}
	outcome := audit.Success
	switch {
	case status >= 300:
		outcome, attrs["status"] = audit.Failure, status
	case aborted:
		outcome = audit.Failure
	}
	record(outcome, attrs)
}

// guacRevoke ends userID's Guacamole sessions (guac.Sessions.Revoke) and
// records the end of every upload that was open on them, and only those
// (other users' idle uploads are the expiry job's).
func (s *Server) guacRevoke(ctx context.Context, userID string) int {
	n := s.GuacSessions.Revoke(ctx, userID)
	s.recordUploadEnds(s.GuacSessions.TakeUserUploadEnds(userID))
	return n
}

// recordUploadEnds writes the end record of uploads that ended without a
// chunk to say so (their token forgotten, idle, over their span): the
// token's owner is the actor, its device the resource when known. Recorded
// on a context of their own: the request or job that ended them (an admin
// revoking someone, say) is not the uploader's, so its address, agent and
// request ID are not put on the record.
func (s *Server) recordUploadEnds(ends []guac.UploadTotals) {
	ctx := context.Background()
	for i := range ends {
		u := &ends[i]
		var actor *authz.Actor
		s.Store.View(func(st *model.State) {
			if usr, ok := st.Users[u.UserID]; ok {
				actor = authz.ActorOf(usr)
			}
		})
		if actor == nil {
			actor = &authz.Actor{UserID: u.UserID}
		}
		attrs := transferAttrs(u.Transfer)
		attrs["part"] = "end"
		uploadTotals(attrs, u)
		resource := ""
		if dev, sess := s.transferSession(u.Conns); dev != "" {
			resource, attrs["session_id"] = "device:"+dev, sess
		}
		s.Audit.Record(authz.WithActor(ctx, actor), "session.file_transfer", audit.Success, resource, attrs)
	}
}

// transferSession finds the device (and RemoteHound session) of a token's
// connections: only when they name exactly one device. Live sessions come
// from the state; a connection no live session has is looked up in the
// history, newest end first (a transfer just after its session ended), as
// BlobAllowed does. The state is read first: a session ending in between is
// then in the history.
func (s *Server) transferSession(conns []string) (deviceID, sessionID string) {
	if len(conns) == 0 {
		return "", ""
	}
	conflict := false
	pick := func(ss *model.Session) {
		switch {
		case deviceID != "" && deviceID != ss.DeviceID:
			conflict = true
		case deviceID == "" || ss.EndedAt.IsZero(): // the live one when a connection ID was reused
			deviceID, sessionID = ss.DeviceID, ss.ID
		}
	}
	want := map[string]bool{}
	for _, c := range conns {
		if c != "" {
			want[c] = true
		}
	}
	s.Store.View(func(st *model.State) {
		for _, ss := range st.Sessions {
			if ss.GuacConnID != "" && slices.Contains(conns, ss.GuacConnID) {
				pick(ss)
				delete(want, ss.GuacConnID)
			}
		}
	})
	if h := s.Store.History(); h != nil && !conflict && len(want) > 0 {
		_ = store.ScanSessions(h, true, func(_ store.HistoryRecord, ss *model.Session) bool {
			if want[ss.GuacConnID] {
				delete(want, ss.GuacConnID) // the newest ended one per connection
				pick(ss)
			}
			return !conflict && len(want) > 0
		})
	}
	if conflict {
		return "", ""
	}
	return deviceID, sessionID
}

// countingWriter counts the bytes and keeps the status of a streamed answer;
// Unwrap lets the reverse proxy flush through it.
type countingWriter struct {
	http.ResponseWriter
	status int
	n      int64
}

// WriteHeader keeps the final status: an informational one (100 Continue,
// 103 Early Hints) is passed on but is not the answer (101 is final).
func (c *countingWriter) WriteHeader(code int) {
	if c.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		c.status = code
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *countingWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	n, err := c.ResponseWriter.Write(b)
	c.n += int64(n)
	return n, err
}

func (c *countingWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// countingBody counts the bytes of an upload chunk forwarded to Guacamole,
// and whether reading the client's body broke (the client went away
// mid-chunk: an abort, though Go's server does not cancel the request's
// context while its body is being read). Atomic: the transport reads the
// body on its own goroutine, which may still be running when the reverse
// proxy returns.
type countingBody struct {
	io.ReadCloser
	n      atomic.Int64
	broken atomic.Bool
}

func (c *countingBody) Read(b []byte) (int, error) {
	n, err := c.ReadCloser.Read(b)
	c.n.Add(int64(n))
	if err != nil && !errors.Is(err, io.EOF) {
		c.broken.Store(true)
	}
	return n, err
}

func (c *countingWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ExpireGuacSessions is the guacamole.session_expiry job: it ends the
// Guacamole sessions (and so the open desktops) of every RemoteHound session
// that is past the idle or absolute limit in Settings, or whose user was
// deleted, disabled or had every session ended (SessionGen). Idle runs from
// the last request carrying the session, console or proxy; an open remote
// desktop counts as use, so only the absolute limit ends one that is open.
// Behind a sign-in proxy RemoteHound does not time sessions (the proxy
// does), so only the user checks apply. One audit record per session ended.
func (s *Server) ExpireGuacSessions(ctx context.Context) error {
	s.sweepGuacHost(ctx)
	if s.GuacSessions == nil {
		return nil
	}
	type user struct {
		gen      int
		disabled bool
	}
	users := map[string]user{}
	var idle, abs time.Duration
	s.Store.View(func(st *model.State) {
		for id, u := range st.Users {
			users[id] = user{gen: u.SessionGen, disabled: u.Disabled}
		}
		idle = time.Duration(st.Settings.SessionIdleMinutes) * time.Minute
		abs = time.Duration(st.Settings.SessionAbsoluteHours) * time.Hour
	})
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	ended := s.GuacSessions.Expire(ctx, func(o guac.Owner, lastSeen time.Time, open bool) string {
		u, ok := users[o.UserID]
		switch {
		case !ok:
			return "user_deleted"
		case u.disabled:
			return "user_disabled"
		case u.gen != o.Gen:
			return "sessions_ended"
		case o.IssuedAt.IsZero(): // proxy sign-in: the proxy times its sessions
			return ""
		case abs > 0 && now.Sub(o.IssuedAt) > abs:
			return "absolute_timeout"
		case idle > 0 && !open && now.Sub(lastSeen) > idle:
			return "idle_timeout"
		}
		return ""
	})
	for _, e := range ended {
		s.Audit.Record(ctx, "session.guacamole_expired", audit.Success, "user:"+e.UserID,
			map[string]any{"reason": e.Reason, "guacamole_sessions": e.Tokens})
	}
	// Uploads open on the sessions just ended, or on tokens forgotten since
	// the last run, and idle or over-span ones on any token.
	s.recordUploadEnds(s.GuacSessions.TakeUploadEnds(now))
	return nil
}

func (s *Server) guacDenied(w http.ResponseWriter, r *http.Request, err error) {
	s.Audit.Record(r.Context(), "session.guacamole_denied", audit.Denied, "", map[string]any{"reason": err.Error()})
	msg := "This remote session link is not yours or has been used. Go back to RemoteHound and select Connect again."
	if errors.Is(err, guac.ErrBadBlob) {
		msg = "This connect link is invalid or expired. Go back to RemoteHound and select Connect again."
	}
	s.fail(w, r, apierr.Forbidden(msg))
}

var errBodyType = errors.New("unsupported body type")

// formOf reads (and restores) an urlencoded body, whatever the method and
// however the media type is spelled (guac.BodyKind, shared with the proxy).
// JSON and octet-stream bodies pass untouched; any other body type is refused
// (multipart included), as is a form body over 1 MiB.
func formOf(r *http.Request) (url.Values, error) {
	switch guac.BodyKind(r) {
	case guac.BodyNone, guac.BodyOpaque:
		return url.Values{}, nil
	case guac.BodyRefused:
		return nil, errBodyType
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	r.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(b) > 1<<20 {
		return nil, errBodyType
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.Header.Set("Content-Type", guac.FormContentType)
	return url.ParseQuery(string(b))
}

// dropTokens removes the Guacamole tokens drop selects from r's header, query
// and form body (not from the path).
func dropTokens(r *http.Request, form url.Values, drop func(string) bool) {
	keep := func(vs []string) (out []string) {
		for _, v := range vs {
			if !drop(v) {
				out = append(out, v)
			}
		}
		return out
	}
	if vs := r.Header.Values("Guacamole-Token"); len(vs) > 0 {
		r.Header.Del("Guacamole-Token")
		for _, v := range keep(vs) {
			r.Header.Add("Guacamole-Token", v)
		}
	}
	if q := r.URL.Query(); q.Has("token") {
		if kept := keep(q["token"]); len(kept) != len(q["token"]) {
			q["token"] = kept
			if len(kept) == 0 {
				q.Del("token")
			}
			r.URL.RawQuery = q.Encode()
		}
	}
	if form.Has("token") {
		kept := keep(form["token"])
		if len(kept) == len(form["token"]) {
			return
		}
		form["token"] = kept
		if len(kept) == 0 {
			form.Del("token")
		}
		b := []byte(form.Encode())
		r.Body = io.NopCloser(bytes.NewReader(b))
		r.ContentLength = int64(len(b))
		r.Header.Set("Content-Length", strconv.Itoa(len(b)))
	}
}

// guacTokens lists every Guacamole auth token the request carries.
func guacTokens(r *http.Request, form url.Values) []string {
	var out []string
	add := func(t string) {
		if t != "" {
			out = append(out, t)
		}
	}
	for _, t := range r.Header.Values("Guacamole-Token") { // every value: the proxy forwards them all
		add(t)
	}
	for _, t := range r.URL.Query()["token"] {
		add(t)
	}
	for _, t := range form["token"] {
		add(t)
	}
	if _, rest, ok := strings.Cut(r.URL.Path, "/api/tokens/"); ok {
		add(strings.SplitN(rest, "/", 2)[0])
	}
	return out
}

func authToken(status int, body []byte) string {
	if status != http.StatusOK {
		return ""
	}
	var v struct {
		AuthToken string `json:"authToken"`
	}
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	return v.AuthToken
}

// captureFrom serves r through next, buffering the (small JSON) answer so the
// token can be checked before anything reaches the browser.
func captureFrom(r *http.Request, next http.Handler) *capture {
	c := &capture{h: http.Header{}}
	next.ServeHTTP(c, r)
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c
}

func (c *capture) writeTo(w http.ResponseWriter) {
	for k, v := range c.h {
		w.Header()[k] = v
	}
	w.WriteHeader(c.status)
	_, _ = w.Write(c.buf.Bytes())
}

type capture struct {
	h      http.Header
	status int
	buf    bytes.Buffer
}

func (c *capture) Header() http.Header { return c.h }
func (c *capture) WriteHeader(code int) {
	if c.status == 0 {
		c.status = code
	}
}
func (c *capture) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	if c.buf.Len()+len(b) > 1<<20 {
		return 0, errors.New("guacamole token answer too large")
	}
	return c.buf.Write(b)
}
func (c *capture) Flush() {}
