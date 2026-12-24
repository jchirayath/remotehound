package integration

// @kind:integration
// @feature:sessions @feature:users

import (
	"context"
	"io"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/authz"
	"github.com/jchirayath/remotehound/internal/model"
)

// liveSessionAs opens a Connect as u and plays guacd: it dials the tunnel
// listener so the session becomes live. Returns the session ID and the conn.
func liveSessionAs(t *testing.T, u *harness, devID string) (string, net.Conn) {
	t.Helper()
	var conn struct{ Data struct{ URL string } }
	u.do("POST", "/api/v1/devices/"+devID+"/connect", map[string]any{"service": "ssh"}, 200, &conn)
	var params map[string]string
	for _, c := range openBlob(t, u, conn.Data.URL).Connections {
		params = c.Parameters
	}
	g, err := net.Dial("tcp", net.JoinHostPort(params["hostname"], params["port"]))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	io.ReadFull(g, make([]byte, 7)) //nolint:errcheck // banner
	var list struct {
		Data []struct {
			ID string `json:"id"`
		}
	}
	for i := 0; i < 200 && len(list.Data) == 0; i++ {
		u.do("GET", "/api/v1/sessions?scope=mine&active=true", nil, 200, &list)
		time.Sleep(10 * time.Millisecond)
	}
	if len(list.Data) != 1 {
		t.Fatalf("no live session: %+v", list.Data)
	}
	return list.Data[0].ID, g
}

// closedSoon reports whether the peer closed g within 3 s.
func closedSoon(g net.Conn) bool {
	g.SetReadDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	_, err := io.ReadAll(g)                            // nil at EOF; a timeout means it stayed open
	return err == nil
}

type accessFixture struct {
	h     *harness
	grp   string
	devID string
	uid   string
	op    *harness
}

func newAccessFixture(t *testing.T) accessFixture { return newAccessFixtureWith(t, nil) }

// newAccessFixtureWith is newAccessFixture with extra environment (e.g. a
// fake Guacamole behind the gate).
func newAccessFixtureWith(t *testing.T, env map[string]string) accessFixture {
	h := startWith(t, env)
	var grp struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	devID := enrollOnline(t, h, grp.Data.ID)
	var u struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "owner@example.com", "role": "operator", "group_ids": []string{grp.Data.ID}}, 201, &u)
	return accessFixture{h: h, grp: grp.Data.ID, devID: devID, uid: u.Data.ID, op: h.as(u.Data.ID)}
}

func (f accessFixture) patchUser(t *testing.T, body map[string]any) {
	t.Helper()
	var cur struct {
		Data struct {
			ETag string `json:"etag"`
		}
	}
	f.h.do("GET", "/api/v1/users/"+f.uid, nil, 200, &cur)
	f.h.do("PATCH", "/api/v1/users/"+f.uid, body, 200, nil, "If-Match", cur.Data.ETag)
}

func auditHas(t *testing.T, h *harness, event, outcome string) bool {
	var aud struct {
		Data []struct{ Event, Outcome string }
	}
	h.do("GET", "/api/v1/audit?page_size=200", nil, 200, &aud)
	for _, e := range aud.Data {
		if e.Event == event && e.Outcome == outcome {
			return true
		}
	}
	return false
}

// countAudit counts event's records among the newest 200.
func countAudit(t *testing.T, h *harness, event string) int {
	var aud struct{ Data []struct{ Event string } }
	h.do("GET", "/api/v1/audit?page_size=200", nil, 200, &aud)
	n := 0
	for _, e := range aud.Data {
		if e.Event == event {
			n++
		}
	}
	return n
}

// S1: demoting the owner ends their live session, and the owner can no longer
// rejoin with control (Join checks device.connect for the owner too).
func TestDemotedOwnerCannotRejoinWithControl(t *testing.T) {
	f := newAccessFixture(t)
	sid, g := liveSessionAs(t, f.op, f.devID)

	// The Join gate on its own (as if termination had not happened yet): the
	// owner's actor is now a viewer → refused, never a control token.
	demoted := &authz.Actor{UserID: f.uid, Email: "owner@example.com", Role: "viewer", GroupIDs: []string{f.grp}}
	if _, err := f.h.app.Devices.Join(context.Background(), demoted, sid); err == nil {
		t.Fatal("a viewer-role owner got a join token")
	}
	removed := &authz.Actor{UserID: f.uid, Email: "owner@example.com", Role: "operator"}
	if _, err := f.h.app.Devices.Join(context.Background(), removed, sid); err == nil {
		t.Fatal("an owner outside the device's group got a join token")
	}

	f.patchUser(t, map[string]any{"role": "viewer"})
	if !closedSoon(g) {
		t.Fatal("demoted owner's live session was not terminated")
	}
	v := f.h.asGen(f.uid, 1)
	var out struct{ Code string }
	v.do("POST", "/api/v1/sessions/"+sid+"/join", nil, 403, &out)
	if !auditHas(t, f.h, "user.sessions_ended", "success") {
		t.Error("audit lacks user.sessions_ended")
	}
}

// S1: disabling a user terminates their live session.
func TestDisabledUsersLiveSessionIsTerminated(t *testing.T) {
	f := newAccessFixture(t)
	_, g := liveSessionAs(t, f.op, f.devID)
	f.patchUser(t, map[string]any{"disabled": true})
	if !closedSoon(g) {
		t.Fatal("disabled user's live session was not terminated")
	}
}

// S1: removing a user from the device's group ends their session and they
// cannot rejoin (404: the device is no longer theirs to see).
func TestUserRemovedFromGroupLosesSession(t *testing.T) {
	f := newAccessFixture(t)
	sid, g := liveSessionAs(t, f.op, f.devID)
	f.patchUser(t, map[string]any{"group_ids": []string{}})
	if !closedSoon(g) {
		t.Fatal("session survived removal from the device's group")
	}
	f.h.asGen(f.uid, 1).do("POST", "/api/v1/sessions/"+sid+"/join", nil, 404, nil)
}

// S1: deleting a user ends their live session.
func TestDeletedUsersLiveSessionIsTerminated(t *testing.T) {
	f := newAccessFixture(t)
	_, g := liveSessionAs(t, f.op, f.devID)
	f.h.do("DELETE", "/api/v1/users/"+f.uid, nil, 204, nil)
	if !closedSoon(g) {
		t.Fatal("deleted user's live session was not terminated")
	}
}

// L5: a session can be shared only with someone who may see its device (a
// member of the device's group) or an admin.
func TestShareRecipientMustBeInTheDevicesGroup(t *testing.T) {
	f := newAccessFixture(t)
	sid, _ := liveSessionAs(t, f.op, f.devID)
	var other struct{ Data struct{ ID string } }
	f.h.do("POST", "/api/v1/groups", map[string]any{"name": "Elsewhere"}, 201, &other)
	var outsider, admin2 struct{ Data struct{ ID string } }
	f.h.do("POST", "/api/v1/users", map[string]any{"email": "out@example.com", "role": "operator", "group_ids": []string{other.Data.ID}}, 201, &outsider)
	f.h.do("POST", "/api/v1/users", map[string]any{"email": "admin2@example.com", "role": "admin"}, 201, &admin2)
	var prob struct{ Errors []struct{ Code string } }
	f.op.do("POST", "/api/v1/sessions/"+sid+"/shares", map[string]any{"user_id": outsider.Data.ID, "mode": "view"}, 400, &prob)
	f.h.as(outsider.Data.ID).do("POST", "/api/v1/sessions/"+sid+"/join", nil, 404, nil)
	f.op.do("POST", "/api/v1/sessions/"+sid+"/shares", map[string]any{"user_id": admin2.Data.ID, "mode": "view"}, 200, nil)
	if !auditHas(t, f.h, "session.share", "failure") && !auditHas(t, f.h, "session.share", "denied") {
		t.Error("refused share not audited")
	}
}

// S1: moving a device to a group its session owner and share grantee are not
// in ends what they have open on it: the owner's live session is terminated,
// the grantee's share removed, both their Guacamole sessions revoked; a
// grantee who is in the new group keeps their share. Someone with nothing open
// on it but a Guacamole token from earlier (which could pick the connection
// again in Guacamole) has that revoked too. A connect link minted before the
// move is refused at the gate (404, as for a device they cannot see). One
// device.access_ended record.
func TestDeviceMovedOutOfGroupEndsAccess(t *testing.T) {
	fg := newFakeGuac(t)
	f := newAccessFixtureWith(t, map[string]string{"RH_GUAC_URL": fg.srv.URL + "/guacamole"})
	var lab struct{ Data struct{ ID string } }
	f.h.do("POST", "/api/v1/groups", map[string]any{"name": "Lab"}, 201, &lab)
	var stays, goes struct{ Data struct{ ID string } }
	f.h.do("POST", "/api/v1/users", map[string]any{"email": "stays@example.com", "role": "operator", "group_ids": []string{f.grp, lab.Data.ID}}, 201, &stays)
	f.h.do("POST", "/api/v1/users", map[string]any{"email": "goes@example.com", "role": "operator", "group_ids": []string{f.grp}}, 201, &goes)
	var earlier struct{ Data struct{ ID string } }
	f.h.do("POST", "/api/v1/users", map[string]any{"email": "earlier@example.com", "role": "operator", "group_ids": []string{f.grp}}, 201, &earlier)

	// A link the owner minted and has not opened yet.
	var pending struct{ Data struct{ URL string } }
	f.op.do("POST", "/api/v1/devices/"+f.devID+"/connect", map[string]any{"service": "ssh"}, 200, &pending)
	pendingData, _ := url.Parse("http://x" + pending.Data.URL)

	sid, g := liveSessionAs(t, f.op, f.devID)
	for _, u := range []string{stays.Data.ID, goes.Data.ID} {
		f.op.do("POST", "/api/v1/sessions/"+sid+"/shares", map[string]any{"user_id": u, "mode": "view"}, 200, nil)
	}
	// Signed in to Guacamole for the device (after the owner's session is live,
	// so that one is attributed); no session of theirs is open on it.
	var old struct{ Data struct{ URL string } }
	earlierH := f.h.as(earlier.Data.ID)
	earlierH.do("POST", "/api/v1/devices/"+f.devID+"/connect", map[string]any{"service": "ssh"}, 200, &old)
	oldData, _ := url.Parse("http://x" + old.Data.URL)
	code, earlierTok := redeem(t, earlierH, oldData.Query().Get("data"))
	if code != 200 || earlierTok == "" {
		t.Fatalf("earlier sign-in: %d %q", code, earlierTok)
	}
	// The grantee who will lose access has a Guacamole session open.
	var join struct{ Data struct{ URL string } }
	goer := f.h.as(goes.Data.ID)
	goer.do("POST", "/api/v1/sessions/"+sid+"/join", nil, 200, &join)
	joinData, _ := url.Parse("http://x" + join.Data.URL)
	code, goerTok := redeem(t, goer, joinData.Query().Get("data"))
	if code != 200 || goerTok == "" {
		t.Fatalf("grantee join: %d %q", code, goerTok)
	}

	var dev struct{ Data struct{ ETag string } }
	f.h.do("GET", "/api/v1/devices/"+f.devID, nil, 200, &dev)
	f.h.do("PATCH", "/api/v1/devices/"+f.devID, map[string]any{"group_id": lab.Data.ID}, 200, nil, "If-Match", dev.Data.ETag)

	if !closedSoon(g) {
		t.Fatal("the owner's live session survived the device moving out of their group")
	}
	if !fg.waitRevoked(goerTok) {
		t.Fatal("the grantee's Guacamole session was not revoked")
	}
	if !fg.waitRevoked(earlierTok) {
		t.Fatal("the Guacamole session of someone who lost access with nothing open was not revoked")
	}
	var shares []string
	f.h.app.Store.View(func(st *model.State) {
		for _, sh := range st.Sessions[sid].Shares {
			shares = append(shares, sh.UserID)
		}
	})
	if len(shares) != 1 || shares[0] != stays.Data.ID {
		t.Fatalf("shares after the move: %v (want only the grantee still in its group)", shares)
	}
	if code, _ := redeem(t, f.op, pendingData.Query().Get("data")); code != 404 {
		t.Fatalf("a link minted before the move redeemed with %d, want 404", code)
	}
	if auditCount(f.h, "device.access_ended", "device:"+f.devID) != 1 {
		t.Fatal("the move's ended access is not audited once")
	}

	// A move that takes nobody's access (back, with everyone left able to
	// reach it) records nothing more.
	f.h.do("GET", "/api/v1/devices/"+f.devID, nil, 200, &dev)
	f.h.do("PATCH", "/api/v1/devices/"+f.devID, map[string]any{"group_id": f.grp}, 200, nil, "If-Match", dev.Data.ETag)
	if auditCount(f.h, "device.access_ended", "device:"+f.devID) != 1 {
		t.Fatal("a move that ended nothing was audited")
	}
}
