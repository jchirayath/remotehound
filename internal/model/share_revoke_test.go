package model

import (
	"testing"
	"time"
)

// A revocation is kept once, until the share would have expired, and drops
// only that grantee's share on that session.
func TestShareRevocations(t *testing.T) {
	now := time.Now().UTC()
	st := NewState()
	st.RevokeShare("ses_a", "usr_a", now.Add(time.Hour), now)
	st.RevokeShare("ses_a", "usr_a", now.Add(time.Hour), now)    // once
	st.RevokeShare("ses_b", "usr_a", now.Add(-time.Minute), now) // expired already: nothing to keep
	if len(st.ShareRevocations) != 1 {
		t.Fatalf("revocations: %+v", st.ShareRevocations)
	}
	ss := &Session{Meta: Meta{ID: "ses_a"}, Shares: []Share{{UserID: "usr_a"}, {UserID: "usr_b"}}}
	DropRevoked(ss, st.ShareRevocations)
	if len(ss.Shares) != 1 || ss.Shares[0].UserID != "usr_b" {
		t.Fatalf("shares: %+v", ss.Shares)
	}
	other := &Session{Meta: Meta{ID: "ses_c"}, Shares: []Share{{UserID: "usr_a"}}}
	DropRevoked(other, st.ShareRevocations)
	if len(other.Shares) != 1 {
		t.Fatalf("another session's share was dropped: %+v", other.Shares)
	}
	// Past their share's expiry, records are dropped by the next revocation.
	later := now.Add(2 * time.Hour)
	st.RevokeShare("ses_d", "usr_d", later.Add(time.Hour), later)
	if len(st.ShareRevocations) != 1 || st.ShareRevocations[0].SessionID != "ses_d" {
		t.Fatalf("expired record kept: %+v", st.ShareRevocations)
	}
}
