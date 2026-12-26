package guac

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jchirayath/remotehound/internal/core/httpx"
	"github.com/jchirayath/remotehound/internal/core/logx"
)

// Sessions ties Guacamole auth tokens and connect blobs to RemoteHound users.
//
// Guacamole knows nothing about RemoteHound users: whoever presents a token
// (Guacamole-Token header, token= query or form field) acts as its session, and
// a sealed ?data= blob can be redeemed as often as Guacamole likes until it
// expires. The /guacamole proxy consults this registry so that
//   - a blob is redeemed by the user it was minted for, and creates at most
//     ONE Guacamole session (a repeat by the same user gets that same session
//     back while it is alive; anyone else, or anyone after revocation, is refused);
//   - a token is accepted only from the RemoteHound user it was issued to,
//     and tokens this process never issued are refused;
//   - logout and every access change revoke the user's Guacamole sessions
//     (DELETE /api/session), which closes their tunnels in Guacamole;
//   - each token remembers the RemoteHound session (SID) it was issued
//     through, and Expire ends the tokens of a session that is past its idle
//     or absolute limit, or whose user was deleted, disabled or had every
//     session ended, so a desktop never outlives the sign-in that opened it.
//
// State is in memory: a restart also drops every tunnel (the SSH server is in
// process), so nothing usable outlives it.
type Sessions struct {
	GuacURL *url.URL // internal, e.g. http://guacamole:8080/guacamole
	HTTP    *httpx.Client
	Key     []byte // the guacamole-auth-json key, to read a blob's user and expiry

	mu     sync.Mutex
	tokens map[string]*tokenInfo  // auth token -> owner
	blobs  map[string]*blobInfo   // sha256(data) -> first redemption
	revGen map[string]uint64      // user -> revocations so far (a token answer from before one is discarded)
	owners map[string]*ownerState // RemoteHound session ID -> what Expire checks
	signIn uint64                 // sign-ins answered so far
	ended  []UploadTotals         // uploads closed with their token, until TakeUploadEnds
}

// Owner is the RemoteHound session a Guacamole token is issued through.
type Owner struct {
	UserID   string
	SID      string
	Gen      int       // the user's session generation when the session was issued
	IssuedAt time.Time // when the session was signed in; zero when RemoteHound does not know (proxy sign-in)
}

type ownerState struct {
	Owner
	lastSeen time.Time // the last request carrying this session (console or proxy)
}

type tokenInfo struct {
	userID    string
	sid       string
	lastUsed  time.Time
	open      int                      // live WebSocket tunnels through the proxy
	signIn    uint64                   // order of the latest sign-in answered with this token; 0: none
	keepUntil time.Time                // until then KeepOlder may answer once for a token from an earlier sign-in
	conns     []string                 // the connection IDs (or joined IDs) of the blob it was redeemed for
	uploads   map[string]*UploadTotals // upload stream (tunnel, index, name) -> the upload open on it (UploadChunk)
}

// UploadChunkSize is the size of every chunk but the last of a file that
// Guacamole 1.6.0's web app uploads (tunnelService.js: CHUNK_SIZE, each a
// POST of file.slice(offset, offset+CHUNK_SIZE)); a shorter chunk, an empty
// one included, is the end of the file.
const UploadChunkSize = 4 << 20

// An upload is identified only by the label the client puts in the URL
// (tunnel, stream index, file name), so what one record covers is bounded:
// at most uploadSpan from its first chunk, closed when a chunk is short
// (end of file), fails, or the stream is idle for uploadIdle.
const (
	uploadIdle       = 2 * time.Minute
	uploadSpan       = 10 * time.Minute
	maxUploadStreams = 64 // per token
)

// Why an upload's record was closed (UploadTotals.Reason).
const (
	EndComplete = "complete" // a short chunk: the end of the file
	EndFailed   = "failed"   // a chunk failed: the web app stops the upload
	EndWindow   = "window"   // uploadSpan since its first chunk
	EndIdle     = "idle"     // no chunk for uploadIdle
	EndEvicted  = "evicted"  // too many open upload streams on the token
	// EndSessionEnded: its token was forgotten (revoked, expired, pruned, evicted).
	EndSessionEnded = "session_ended"
)

// maxEndedUploads bounds the uploads waiting for TakeUploadEnds.
const maxEndedUploads = 4096

// UploadTotals is what an upload's chunks forwarded so far add up to.
type UploadTotals struct {
	Transfer
	UserID   string   // the token's owner
	Conns    []string // the token's connections (its device)
	Started  time.Time
	last     time.Time
	Chunks   int
	Bytes    int64
	Complete bool   // ended with a short chunk
	Reason   string // why it was closed (End*)
}

// UploadStep says what to record for one upload chunk.
type UploadStep struct {
	Start  bool           // record the chunk: the first one that worked of an upload, or any that failed
	End    *UploadTotals  // the upload this chunk belongs to was closed by it, with its totals
	Closed []UploadTotals // other uploads on the token closed now (idle, over their span, evicted)
}

// UploadChunk tracks an upload chunk of n bytes forwarded through token.
// A chunk that failed (worked false) is reported but never opens, extends or
// renews an upload; it closes the one open on its stream. Unknown token:
// Start, nothing tracked.
func (s *Sessions) UploadChunk(token string, t Transfer, n int64, now time.Time, worked bool) UploadStep {
	s.mu.Lock()
	defer s.mu.Unlock()
	ti, ok := s.tokens[token]
	if !ok {
		return UploadStep{Start: true}
	}
	step := UploadStep{Closed: sweepLocked(ti, now)}
	key := t.Tunnel + "\x00" + strconv.Itoa(t.Index) + "\x00" + t.Name
	u := ti.uploads[key]
	if !worked {
		step.Start = true
		if u != nil {
			u.Bytes += n // forwarded before the chunk failed or was abandoned
			u.Reason = EndFailed
			step.End = u
			delete(ti.uploads, key)
		}
		return step
	}
	if u == nil {
		if ti.uploads == nil {
			ti.uploads = map[string]*UploadTotals{}
		}
		if len(ti.uploads) >= maxUploadStreams { // full: close the oldest
			oldest := ""
			for k, o := range ti.uploads {
				if oldest == "" || o.Started.Before(ti.uploads[oldest].Started) {
					oldest = k
				}
			}
			ti.uploads[oldest].Reason = EndEvicted
			step.Closed = append(step.Closed, *ti.uploads[oldest])
			delete(ti.uploads, oldest)
		}
		u = &UploadTotals{Transfer: t, UserID: ti.userID, Conns: ti.conns, Started: now}
		ti.uploads[key] = u
		step.Start = true
	}
	u.last = now
	u.Chunks++
	u.Bytes += n
	if n < UploadChunkSize {
		u.Complete, u.Reason = true, EndComplete
		step.End = u
		delete(ti.uploads, key)
	}
	return step
}

// sweepLocked closes a token's uploads that have run their course: idle for
// uploadIdle, or uploadSpan since their first chunk.
func sweepLocked(ti *tokenInfo, now time.Time) []UploadTotals {
	var out []UploadTotals
	for k, u := range ti.uploads {
		switch {
		case now.Sub(u.last) >= uploadIdle:
			u.Reason = EndIdle
		case now.Sub(u.Started) >= uploadSpan:
			u.Reason = EndWindow
		default:
			continue
		}
		out = append(out, *u)
		delete(ti.uploads, k)
	}
	return out
}

// forgetLocked deletes a token; its open uploads wait for TakeUploadEnds,
// ended with it (EndSessionEnded).
func (s *Sessions) forgetLocked(token string) {
	if ti := s.tokens[token]; ti != nil {
		for _, u := range ti.uploads {
			if len(s.ended) >= maxEndedUploads {
				logx.L().Warn("Upload end records dropped", logx.Event("guacamole.upload_ends_dropped"))
				break
			}
			u.Reason = EndSessionEnded
			s.ended = append(s.ended, *u)
		}
	}
	delete(s.tokens, token)
}

// TakeUploadEnds returns, once each, the uploads that ended without a chunk
// to say so: those whose token was forgotten, and those idle or over their
// span on any token (the session-expiry job and the proxy call it), so each
// gets its end record without the token being used again.
func (s *Sessions) TakeUploadEnds(now time.Time) []UploadTotals {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.ended
	s.ended = nil
	for _, ti := range s.tokens {
		out = append(out, sweepLocked(ti, now)...)
	}
	return out
}

// TakeUserUploadEnds returns, once each, the uploads of userID that ended
// with their token (a revocation of that user); everyone else's stay for
// TakeUploadEnds.
func (s *Sessions) TakeUserUploadEnds(userID string) []UploadTotals {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []UploadTotals
	kept := s.ended[:0]
	for _, u := range s.ended {
		if u.UserID == userID {
			out = append(out, u)
		} else {
			kept = append(kept, u)
		}
	}
	s.ended = kept
	return out
}

type blobInfo struct {
	userID  string
	expires time.Time
	pending bool   // first redemption in flight
	gen     uint64 // the user's revocation generation when the redemption started
	token   string // "" once revoked
	body    []byte // Guacamole's /api/tokens answer, replayed to the same user
}

// Errors returned by Redeem / Allow (the proxy maps them to 403).
var (
	ErrForeignBlob   = errors.New("connect link belongs to another user")
	ErrBlobUsed      = errors.New("connect link already used")
	ErrBadBlob       = errors.New("connect link is invalid or expired")
	ErrForeignToken  = errors.New("guacamole token belongs to another user")
	ErrUnknownToken  = errors.New("guacamole token not issued through this RemoteHound")
	maxTokenIdle     = 24 * time.Hour
	maxTrackedTokens = 20000
)

const (
	keepOlderFor = 30 * time.Second // the web app ends the older sign-in at once; this allows for a slow network
	inUseFor     = time.Minute      // a token used this recently counts as in use (the HTTP tunnel, a tab still opening)
)

func (s *Sessions) init() {
	if s.tokens == nil {
		s.tokens = map[string]*tokenInfo{}
		s.blobs = map[string]*blobInfo{}
		s.revGen = map[string]uint64{}
		s.owners = map[string]*ownerState{}
	}
}

// BlobHash identifies a sealed blob without keeping it.
func BlobHash(data string) string {
	h := sha256.Sum256([]byte(data))
	return hex.EncodeToString(h[:])
}

// Redeem is called before a POST /api/tokens carrying data= is forwarded.
// It returns (cached answer, nil) when the same user repeats a redemption of a
// blob whose session is still alive; (nil, nil) when the request may go to
// Guacamole (the caller must then report the result with Redeemed); or an error.
func (s *Sessions) Redeem(userID, email, data string, now time.Time) ([]byte, error) {
	d, err := Open(s.Key, data)
	if err != nil || d.Expires <= now.UnixMilli() {
		return nil, ErrBadBlob
	}
	if !strings.EqualFold(d.Username, email) {
		return nil, ErrForeignBlob
	}
	h := BlobHash(data)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.pruneLocked(now)
	if b, ok := s.blobs[h]; ok {
		if b.userID == userID && !b.pending && b.token != "" {
			if t, ok := s.tokens[b.token]; ok {
				t.lastUsed = now
				s.signedInLocked(t, now)
				return b.body, nil
			}
		}
		return nil, ErrBlobUsed
	}
	s.blobs[h] = &blobInfo{userID: userID, expires: time.UnixMilli(d.Expires), pending: true, gen: s.revGen[userID]}
	return nil, nil
}

// Gen returns userID's revocation generation; pass it to Bind for a token
// answer to a request forwarded after this call.
func (s *Sessions) Gen(userID string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	return s.revGen[userID]
}

// Redeemed records Guacamole's answer to a forwarded redemption: token is ""
// when Guacamole refused it (the blob may then be tried again). If the user
// was revoked while the redemption was in flight, the new session is not
// bound and Guacamole is told to end it (fail closed). It reports whether the
// token was bound; when false the caller must not hand it out.
func (s *Sessions) Redeemed(ctx context.Context, o Owner, data, token string, body []byte, now time.Time) bool {
	userID := o.UserID
	h := BlobHash(data)
	s.mu.Lock()
	s.init()
	b, ok := s.blobs[h]
	if token == "" {
		if ok && b.pending {
			delete(s.blobs, h)
		}
		s.mu.Unlock()
		return false
	}
	if !ok || b.gen != s.revGen[userID] {
		if ok {
			b.pending, b.token, b.body = false, "", nil // stays used until it expires
		}
		s.mu.Unlock()
		s.revokeTokens(ctx, []string{token})
		return false
	}
	b.pending, b.token, b.body = false, token, append([]byte{}, body...)
	s.bindLocked(token, o, now)
	if t, ok := s.tokens[token]; ok && t.userID == userID {
		s.signedInLocked(t, now)
		t.conns = blobConns(s.Key, data)
	}
	s.mu.Unlock()
	return true
}

func (s *Sessions) signedInLocked(t *tokenInfo, now time.Time) {
	s.signIn++
	t.signIn, t.keepUntil = s.signIn, now.Add(keepOlderFor)
}

// KeepOlder reports whether a request to end token's Guacamole session is only
// Guacamole's web app tidying up after a newer sign-in in the same browser, while
// the older session is in use in another tab. The app keeps one sign-in per
// browser and ends the previous one as soon as a new one is answered, which would
// close the user's other terminal or desktop. Each sign-in excuses one such
// request, for a short time, and only for the same user and RemoteHound session;
// a log out, and everything Revoke and Expire do, ends sessions as always.
// Call it before Allow, which marks the token as used.
func (s *Sessions) KeepOlder(userID, sid, token string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.tokens[token]
	if !ok || old.userID != userID || old.sid != sid {
		return false
	}
	// The earliest sign-in after the old one: with several opened together, each
	// request then finds its own.
	var newer *tokenInfo
	for _, t := range s.tokens {
		if t.signIn > old.signIn && t.userID == userID && t.sid == sid && now.Before(t.keepUntil) &&
			(newer == nil || t.signIn < newer.signIn) {
			newer = t
		}
	}
	if newer == nil {
		return false
	}
	newer.keepUntil = time.Time{}
	return old.open > 0 || now.Sub(old.lastUsed) < inUseFor
}

// Bind records that token belongs to userID: a token answer to a request
// whose own token(s) presented Allow approved for userID at generation gen.
// If the user was revoked since, or any presented token is no longer theirs,
// the new session is ended instead. It reports whether the token was bound.
func (s *Sessions) Bind(ctx context.Context, token string, o Owner, gen uint64, presented []string, now time.Time) bool {
	userID := o.UserID
	s.mu.Lock()
	s.init()
	still := gen == s.revGen[userID]
	for _, p := range presented {
		if t, ok := s.tokens[p]; !ok || t.userID != userID {
			still = false
		}
	}
	if !still {
		s.mu.Unlock()
		s.revokeTokens(ctx, []string{token})
		return false
	}
	s.bindLocked(token, o, now)
	if t, ok := s.tokens[token]; ok && len(t.conns) == 0 {
		for _, p := range presented { // another token for the same session: same connections
			if pt := s.tokens[p]; pt != nil && pt != t {
				t.conns = append(t.conns, pt.conns...)
			}
		}
	}
	s.mu.Unlock()
	return true
}

// Connections returns the connection IDs of the blob token was redeemed for
// (a joined session's ID for a join), nil for a token it does not track.
func (s *Sessions) Connections(token string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.tokens[token]; ok {
		return slices.Clone(t.conns)
	}
	return nil
}

// blobConns lists a blob's connection IDs (ID, or Join for a join).
func blobConns(key []byte, data string) []string {
	d, err := Open(key, data)
	if err != nil {
		return nil
	}
	var out []string
	for _, c := range d.Connections {
		switch {
		case c.ID != "":
			out = append(out, c.ID)
		case c.Join != "":
			out = append(out, c.Join)
		}
	}
	return out
}

func (s *Sessions) bindLocked(token string, o Owner, now time.Time) {
	userID := o.UserID
	if t, ok := s.tokens[token]; ok && t.userID != userID {
		return // never re-bind someone else's token
	}
	if t, ok := s.tokens[token]; ok && t.sid != "" {
		o.SID = t.sid // a re-authentication keeps the session it was first issued through
	}
	if os, ok := s.owners[o.SID]; ok {
		if now.After(os.lastSeen) {
			os.lastSeen = now
		}
	} else {
		s.owners[o.SID] = &ownerState{Owner: o, lastSeen: now}
	}
	if _, known := s.tokens[token]; !known && len(s.tokens) >= maxTrackedTokens {
		// Only a new token makes room: re-binding a tracked one (it may be the oldest) must not
		// revoke the very token being refreshed.
		s.pruneLocked(now)
		var oldest string
		for k, t := range s.tokens {
			if t.open > 0 {
				continue // an open desktop must stay reachable by Expire and Revoke
			}
			if oldest == "" || t.lastUsed.Before(s.tokens[oldest].lastUsed) {
				oldest = k
			}
		}
		if oldest != "" {
			s.forgetLocked(oldest)
			s.revokeTokens(context.Background(), []string{oldest}) // fail closed: forgotten means ended
		}
	}
	if t, ok := s.tokens[token]; ok {
		// In place: an open tunnel's count (TunnelOpened) stays on this entry.
		t.sid, t.lastUsed = o.SID, now
		return
	}
	s.tokens[token] = &tokenInfo{userID: userID, sid: o.SID, lastUsed: now}
}

// Seen records a request carrying RemoteHound session sid whose idle clock
// now runs from lastSeen (the session cookie's own last-seen time). Cheap:
// only sessions that hold Guacamole tokens are tracked.
func (s *Sessions) Seen(sid string, lastSeen time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.owners[sid]; ok && lastSeen.After(o.lastSeen) {
		o.lastSeen = lastSeen
	}
}

// TunnelOpened counts a live WebSocket tunnel on each of tokens until the
// returned func is called: a session with an open remote desktop is in use,
// so Expire does not end it for being idle (the absolute limit still applies).
func (s *Sessions) TunnelOpened(tokens []string) (closed func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	var held []string
	for _, tok := range tokens {
		if t, ok := s.tokens[tok]; ok {
			t.open++
			held = append(held, tok)
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			// Looked up again by token: whatever entry holds it now (it may
			// have been re-bound, revoked or expired meanwhile) is the one
			// counted, never a stale copy; never below zero.
			for _, tok := range held {
				if t, ok := s.tokens[tok]; ok && t.open > 0 {
					t.open--
				}
			}
		})
	}
}

// Expired is one RemoteHound session whose Guacamole sessions Expire ended.
type Expired struct {
	Owner
	Reason string // what check returned
	Tokens int
}

// Expire ends the Guacamole sessions of every RemoteHound session for which
// check returns a reason ("" keeps it): the tokens are forgotten at once (the
// proxy refuses them from now on) and Guacamole is asked, in the background,
// to end those sessions, which closes their tunnels. check gets the session,
// its last-seen time and whether a tunnel of it is open; it runs under the
// registry's lock, so it must not call back into Sessions.
func (s *Sessions) Expire(ctx context.Context, check func(o Owner, lastSeen time.Time, tunnelOpen bool) string) []Expired {
	s.mu.Lock()
	s.init()
	type held struct {
		toks []string
		open bool
	}
	bySID := map[string]*held{}
	for k, t := range s.tokens {
		h := bySID[t.sid]
		if h == nil {
			h = &held{}
			bySID[t.sid] = h
		}
		h.toks = append(h.toks, k)
		h.open = h.open || t.open > 0
	}
	var out []Expired
	var toks []string
	for sid, o := range s.owners {
		h := bySID[sid]
		if h == nil {
			delete(s.owners, sid) // no tokens left: nothing to end
			continue
		}
		reason := check(o.Owner, o.lastSeen, h.open)
		if reason == "" {
			continue
		}
		for _, k := range h.toks {
			s.forgetLocked(k)
		}
		for _, b := range s.blobs {
			if b.token != "" && slices.Contains(h.toks, b.token) {
				b.token, b.body = "", nil // stays used until it expires
			}
		}
		delete(s.owners, sid)
		toks = append(toks, h.toks...)
		out = append(out, Expired{Owner: o.Owner, Reason: reason, Tokens: len(h.toks)})
	}
	s.mu.Unlock()
	s.revokeTokens(ctx, toks)
	return out
}

// Stale returns the tokens this process does not track: issued before a
// restart, revoked, pruned, or never issued here. The proxy removes them
// before forwarding, so they authenticate nothing.
func (s *Sessions) Stale(tokens []string) map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	var out map[string]bool
	for _, t := range tokens {
		if _, ok := s.tokens[t]; !ok {
			if out == nil {
				out = map[string]bool{}
			}
			out[t] = true
		}
	}
	return out
}

// Allow checks every token a request by userID carries and returns, from
// the same locked section, the user's revocation generation (for Bind).
func (s *Sessions) Allow(userID string, tokens []string, now time.Time) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	for _, token := range tokens {
		t, ok := s.tokens[token]
		switch {
		case !ok:
			return 0, ErrUnknownToken
		case t.userID != userID:
			return 0, ErrForeignToken
		}
	}
	for _, token := range tokens {
		s.tokens[token].lastUsed = now
	}
	return s.revGen[userID], nil
}

// Revoke forgets every token of userID at once (the proxy refuses them from
// now on) and asks Guacamole to end those sessions in the background. It
// returns how many sessions were revoked.
func (s *Sessions) Revoke(ctx context.Context, userID string) int {
	s.mu.Lock()
	s.init()
	s.revGen[userID]++
	var toks []string
	for k, t := range s.tokens {
		if t.userID == userID {
			toks = append(toks, k)
			s.forgetLocked(k)
		}
	}
	for _, b := range s.blobs {
		if b.userID == userID {
			b.token, b.body = "", nil
		}
	}
	s.mu.Unlock()
	s.revokeTokens(ctx, toks)
	return len(toks)
}

// Discard ends a Guacamole session RemoteHound will not hand out.
func (s *Sessions) Discard(ctx context.Context, token string) { s.revokeTokens(ctx, []string{token}) }

// revokeTokens asks Guacamole, in the background, to end each token's session.
func (s *Sessions) revokeTokens(ctx context.Context, toks []string) {
	if len(toks) == 0 || s.HTTP == nil || s.GuacURL == nil {
		return
	}
	bg := context.WithoutCancel(ctx)
	go func() {
		for _, tok := range toks {
			s.deleteSession(bg, tok)
		}
	}()
}

func (s *Sessions) deleteSession(ctx context.Context, token string) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.GuacURL.String()+"/api/session", nil)
	if err != nil {
		return
	}
	req.Header.Set("Guacamole-Token", token)
	resp, err := s.HTTP.Do(req)
	if err != nil {
		logx.L().WarnContext(ctx, "Guacamole session revoke failed", logx.Event("guacamole.revoke_failed"), logx.Err(err))
		return
	}
	resp.Body.Close()
}

func (s *Sessions) pruneLocked(now time.Time) {
	for k, b := range s.blobs {
		if !now.Before(b.expires) {
			delete(s.blobs, k)
		}
	}
	for k, t := range s.tokens {
		if now.Sub(t.lastUsed) > maxTokenIdle && t.open == 0 {
			s.forgetLocked(k)
		}
	}
}
