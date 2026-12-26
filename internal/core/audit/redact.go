package audit

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

// Attr-level redaction: a value that must stay readable for a while (the
// email of a refused sign-in, a transferred file's name) and then only
// linkable. A producer passes RedactAfter(value, d) as the attr; the record
// keeps the value as it is and carries a Redaction: when it is due, the
// attr, and the keyed hash of the value (MAC). After At, the retention job
// (RedactDue) replaces the value with RedactedPrefix+MAC, so the same value
// in two records still shows the same hash.
//
// The chain hash never covers the plain value: chainHash takes it over the
// record with each scheduled attr replaced by its redacted form, so the
// rewrite changes no hash and Verify passes before and after. The plain value
// is still bound to the record: Verify recomputes its keyed hash and refuses
// a record whose value does not match the MAC (edited), and the schedule
// itself is under the chain hash (removing it, or changing the MAC, breaks
// it). What Verify cannot check is a value whose MAC was made with another
// key (the server key changed within the window): those are counted and
// logged (audit.verify_unchecked), not passed silently. Without the key an
// editor can only redact early (replace a value with its own hash), which
// loses detail but forges nothing.

// RedactedPrefix starts a redacted value: RedactedPrefix + the keyed hash.
const RedactedPrefix = "hmac:"

// Redactable is an attr value that Record keeps readable for After, then
// the retention job replaces with its keyed hash. Make one with RedactAfter.
type Redactable struct {
	Value string
	After time.Duration
}

// RedactAfter marks value to be replaced by its keyed hash after d.
func RedactAfter(value string, d time.Duration) Redactable { return Redactable{Value: value, After: d} }

// Redaction is one attr's schedule, part of the record and of its hash.
type Redaction struct {
	Attr string    `json:"attr"`
	At   time.Time `json:"at"`  // due from then
	MAC  string    `json:"mac"` // keyed hash of the value (hex, 128 bits)
	Key  string    `json:"key"` // which key made MAC (see keyID)
}

// macLen: hex characters kept of the HMAC (128 bits: enough to link, short to read).
const macLen = 32

// SetRedactKey sets the keyed hash used for redaction: the server's, so the
// same value hashes the same across restarts (app.New: a purpose-bound MAC
// under the session key). Open starts with a random key of its own.
func (l *Log) SetRedactKey(mac func([]byte) []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.mac = mac
	l.keyID = keyIDOf(mac)
}

func keyIDOf(mac func([]byte) []byte) string {
	return hex.EncodeToString(mac([]byte("remotehound audit redaction key id")))[:16]
}

// fallbackMAC hashes the values Record logs for a nil Log.
var (
	fallbackMAC   = randomKey()
	fallbackKeyID = keyIDOf(fallbackMAC)
)

// randomKey is the key a Log uses until SetRedactKey.
func randomKey() func([]byte) []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k) // crypto/rand.Read does not fail (Go 1.24+)
	return func(b []byte) []byte {
		m := hmac.New(sha256.New, k)
		m.Write(b)
		return m.Sum(nil)
	}
}

// macOf is the keyed hash of a value, under a purpose label.
func macOf(mac func([]byte) []byte, v string) string {
	return hex.EncodeToString(mac(append([]byte("audit-redact\x00"), v...)))[:macLen]
}

// schedule turns the Redactable attrs of out (already sanitized) into plain
// values and returns their schedules, sorted by attr.
func schedule(out map[string]any, now time.Time, mac func([]byte) []byte, keyID string) []Redaction {
	var rs []Redaction
	for k, v := range out {
		r, ok := v.(Redactable)
		if !ok {
			continue
		}
		out[k] = r.Value
		rs = append(rs, Redaction{Attr: k, At: now.Add(r.After), MAC: macOf(mac, r.Value), Key: keyID})
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].Attr < rs[j].Attr })
	return rs
}

// hashForm is e as its chain hash sees it: each scheduled attr in its
// redacted form, whether or not the file still holds the plain value.
func hashForm(e Event) Event {
	if len(e.Redact) == 0 || e.Attrs == nil {
		return e
	}
	attrs := make(map[string]any, len(e.Attrs))
	for k, v := range e.Attrs {
		attrs[k] = v
	}
	for _, r := range e.Redact {
		if _, ok := attrs[r.Attr]; ok {
			attrs[r.Attr] = RedactedPrefix + r.MAC
		}
	}
	e.Attrs = attrs
	return e
}

// checkRedactable reports whether e's scheduled values are bound to it: each
// is either redacted or a string whose keyed hash is its MAC. unchecked
// counts values whose MAC another key made.
func checkRedactable(e Event, mac func([]byte) []byte, keyID string) (ok bool, unchecked int) {
	for _, r := range e.Redact {
		s, isStr := e.Attrs[r.Attr].(string)
		switch {
		case !isStr:
			return false, unchecked
		case s == RedactedPrefix+r.MAC:
		case r.Key != keyID || mac == nil:
			unchecked++
		case !hmac.Equal([]byte(macOf(mac, s)), []byte(r.MAC)):
			return false, unchecked
		}
	}
	return true, unchecked
}

// redactLine returns line with every due value redacted, or ok=false when
// nothing is due (or the result would not keep the record's hash: then the
// line is left as it is). ids gets the record's ID and the attrs redacted.
func redactLine(line []byte, now time.Time) (out []byte, id string, attrs map[string]string, ok bool) {
	if !bytes.Contains(line, []byte(`"redact":`)) {
		return nil, "", nil, false
	}
	var e Event
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber() // numbers re-encode exactly as written
	if d.Decode(&e) != nil || len(e.Redact) == 0 {
		return nil, "", nil, false
	}
	attrs = map[string]string{}
	for _, r := range e.Redact {
		s, isStr := e.Attrs[r.Attr].(string)
		if !isStr || s == RedactedPrefix+r.MAC || now.Before(r.At) {
			continue
		}
		e.Attrs[r.Attr] = RedactedPrefix + r.MAC
		attrs[r.Attr] = RedactedPrefix + r.MAC
	}
	if len(attrs) == 0 || chainHash(e) != e.Hash {
		return nil, "", nil, false
	}
	b, err := json.Marshal(e)
	if err != nil {
		return nil, "", nil, false
	}
	return b, e.ID, attrs, true
}

// RedactDue replaces every value whose redaction is due at now with its
// keyed hash (retention job). The file is rewritten like Prune does (the
// lock only at the ends); lines with nothing due stay byte-for-byte, and no
// record's hash changes. It returns how many values were redacted.
func (l *Log) RedactDue(now time.Time) (int, error) {
	n := 0
	done := map[string]map[string]string{}
	err := l.rewrite(func(line []byte) ([]byte, bool) {
		out, id, attrs, ok := redactLine(line, now)
		if !ok {
			return line, false
		}
		n += len(attrs)
		done[id] = attrs
		return out, true
	}, func() {
		for i := range l.recent {
			attrs, ok := done[l.recent[i].ID]
			if !ok {
				continue
			}
			m := make(map[string]any, len(l.recent[i].Attrs))
			for k, v := range l.recent[i].Attrs {
				m[k] = v
			}
			for k, v := range attrs {
				m[k] = v
			}
			l.recent[i].Attrs = m // a new map: List callers may hold the old one
		}
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}
