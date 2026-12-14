// Device online/offline alerts end to end in-process: real enrollment and
// tunnel logins/logouts over SSH, the device's alert switches through the
// API, the presence watcher on a fake clock, and the notifier with a
// capturing mailer.
//
// @kind:integration
// @feature:device-alerts @feature:notifications @feature:devices
package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/presence"
)

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	c       *fakeClock
	at      time.Time
	f       func()
	stopped bool
}

func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := !t.stopped
	t.stopped = true
	return was
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

func (c *fakeClock) AfterFunc(d time.Duration, f func()) presence.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return t
}

func (c *fakeClock) pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, t := range c.timers {
		if !t.stopped {
			n++
		}
	}
	return n
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	end := c.now.Add(d)
	c.mu.Unlock()
	for {
		c.mu.Lock()
		sort.SliceStable(c.timers, func(i, j int) bool { return c.timers[i].at.Before(c.timers[j].at) })
		var next *fakeTimer
		for _, t := range c.timers {
			if !t.stopped && !t.at.After(end) {
				next = t
				break
			}
		}
		if next == nil {
			c.now = end
			c.mu.Unlock()
			return
		}
		next.stopped = true
		c.now = next.at
		c.mu.Unlock()
		next.f()
	}
}

// presenceDevice enrolls a device and returns its ID and a function that
// opens its tunnel (the watchdog's login) and returns the client to close.
func presenceDevice(t *testing.T, h *harness, groupID string) (string, func() *ssh.Client) {
	t.Helper()
	var settings struct{ Data struct{ ETag string } }
	h.do("GET", "/api/v1/settings", nil, 200, &settings)
	h.do("PATCH", "/api/v1/settings", map[string]any{"public_url": h.srv.URL, "ssh_public_host": "127.0.0.1",
		"ssh_public_port": h.app.Tunnel.Addr().(*net.TCPAddr).Port}, 200, nil, "If-Match", settings.Data.ETag)
	var enr struct{ Data struct{ Code string } }
	h.do("POST", "/api/v1/enrollments", map[string]any{"name": "presence-box", "group_id": groupID}, 201, &enr)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	sp, _ := ssh.NewPublicKey(pub)
	var res struct {
		Data struct {
			DeviceID string `json:"device_id"`
			SSHPort  int    `json:"ssh_port"`
		} `json:"data"`
	}
	h.do("POST", "/api/v1/enroll", map[string]any{"code": enr.Data.Code, "public_key": string(ssh.MarshalAuthorizedKey(sp)), "hostname": "presence-box", "os": "linux",
		"services": []map[string]any{{"kind": "ssh", "remote_port": 22}}}, 201, &res)
	id := res.Data.DeviceID
	dial := func() *ssh.Client {
		t.Helper()
		cl, err := ssh.Dial("tcp", "127.0.0.1:"+strconv.Itoa(res.Data.SSHPort), &ssh.ClientConfig{User: id, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(h.app.Tunnel.HostKey()), Timeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cl.Close() })
		sess, _ := cl.NewSession()
		sess.Stdin = strings.NewReader("")
		if err := sess.Start("agent v1 os=linux services=ssh:22"); err != nil {
			t.Fatal(err)
		}
		return cl
	}
	return id, dial
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestDeviceOnlineOfflineAlerts(t *testing.T) {
	h, m := startWithMail(t)
	fc := &fakeClock{now: time.Now()}
	h.app.Presence.Clock = fc
	h.app.Presence.Start()
	fc.Advance(11 * time.Minute) // past the start's grace period

	var grp, other struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Ops"}, 201, &grp)
	h.do("POST", "/api/v1/groups", map[string]any{"name": "Other"}, 201, &other)
	id, dial := presenceDevice(t, h, grp.Data.ID)
	res := "device:" + id
	cl := dial()
	waitFor(t, "first login", func() bool { return h.app.Tunnel.Online(id) && auditCount(h, "device.connect_tunnel", res) == 1 })
	_ = h.app.Notifier.SendQueued(context.Background())
	base := len(m.all()) // the "new device joined" e-mail

	// Switches: off by default; who may set them.
	var dev struct {
		Data struct {
			NotifyOnline  bool `json:"notify_online"`
			NotifyOffline bool `json:"notify_offline"`
		}
	}
	h.do("GET", "/api/v1/devices/"+id, nil, 200, &dev)
	if dev.Data.NotifyOnline || dev.Data.NotifyOffline {
		t.Fatalf("switches on by default: %+v", dev.Data)
	}
	var viewer, opOther, opSame struct{ Data struct{ ID string } }
	h.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "role": "viewer", "group_ids": []string{grp.Data.ID}}, 201, &viewer)
	h.do("POST", "/api/v1/users", map[string]any{"email": "op-other@example.com", "role": "operator", "group_ids": []string{other.Data.ID}}, 201, &opOther)
	h.do("POST", "/api/v1/users", map[string]any{"email": "op@example.com", "role": "operator", "group_ids": []string{grp.Data.ID}}, 201, &opSame)
	on := map[string]any{"notify_online": true, "notify_offline": true}
	h.as(viewer.Data.ID).do("PATCH", "/api/v1/devices/"+id+"/alerts", on, 403, nil)  // the role cannot edit devices
	h.as(opOther.Data.ID).do("PATCH", "/api/v1/devices/"+id+"/alerts", on, 404, nil) // another group's device: not found
	// An unknown, oversized ID is 404 and is not copied into the audit trail.
	long := "dev_" + strings.Repeat("x", 300)
	h.do("PATCH", "/api/v1/devices/"+long+"/alerts", on, 404, nil)
	if auditCount(h, "device.update", "device:"+long) != 0 || auditCount(h, "device.update", "device:invalid") != 1 {
		t.Fatal("the raw path ID reached the audit trail")
	}
	h.do("PATCH", "/api/v1/devices/"+id+"/alerts", map[string]any{}, 400, nil)
	h.do("PATCH", "/api/v1/devices/"+id+"/alerts", map[string]any{"notify_online": "yes"}, 400, nil)
	h.as(opSame.Data.ID).do("PATCH", "/api/v1/devices/"+id+"/alerts", on, 200, &dev)
	if !dev.Data.NotifyOnline || !dev.Data.NotifyOffline {
		t.Fatalf("switches not set: %+v", dev.Data)
	}
	var aud struct {
		Data []struct {
			Event, Outcome, Resource string
			Attrs                    map[string]any
		}
	}
	h.do("GET", "/api/v1/audit?event=device.update", nil, 200, &aud)
	ok, denied := 0, 0
	for _, e := range aud.Data {
		if e.Resource == res && e.Outcome == "success" && e.Attrs["fields"] == "notify_online,notify_offline" {
			ok++
		}
		if e.Resource == res && e.Outcome == "denied" {
			denied++
		}
	}
	if ok != 1 || denied != 1 {
		t.Fatalf("device.update audit: %d success, %d denied: %+v", ok, denied, aud.Data)
	}
	h.do("PATCH", "/api/v1/devices/"+id+"/alerts", on, 200, nil) // no change: not audited again
	if n := auditCount(h, "device.update", res); n != 2 {
		t.Fatalf("device.update records = %d", n)
	}

	down := func(c *ssh.Client) {
		t.Helper()
		c.Close()
		waitFor(t, "the offline timer", func() bool { return !h.app.Tunnel.Online(id) && fc.pending() > 0 })
	}
	up := func() *ssh.Client {
		t.Helper()
		c := dial()
		waitFor(t, "the login", func() bool { return h.app.Tunnel.Online(id) && fc.pending() == 0 })
		return c
	}

	// A short drop (under both thresholds): nothing.
	down(cl)
	fc.Advance(3 * time.Minute)
	cl = up()
	fc.Advance(30 * time.Minute)
	if auditCount(h, presence.EventOffline, res)+auditCount(h, presence.EventOnline, res) != 0 {
		t.Fatal("a short drop raised a notice")
	}

	// Offline past the threshold: one notice, mailed; back after 12 min: one "came online".
	down(cl)
	fc.Advance(9 * time.Minute)
	if auditCount(h, presence.EventOffline, res) != 0 {
		t.Fatal("offline notice before the threshold")
	}
	fc.Advance(2 * time.Minute)
	if auditCount(h, presence.EventOffline, res) != 1 {
		t.Fatal("no offline notice after the threshold")
	}
	fc.Advance(time.Minute)
	cl = up()
	waitFor(t, "the online notice", func() bool { return auditCount(h, presence.EventOnline, res) == 1 })
	_ = h.app.Notifier.SendQueued(context.Background())
	got := m.all()[base:]
	if len(got) != 2 || !strings.Contains(got[0].subject, "Device went offline: presence-box") ||
		!strings.Contains(got[1].subject, "Device came online: presence-box") || !strings.Contains(got[1].body, "/devices/"+id) {
		t.Fatalf("e-mails: %+v", got)
	}

	// An admin who opted out of device_status gets no e-mail (the audit
	// record still happens). Past the cooldown first.
	h.do("PUT", "/api/v1/me/notifications", map[string]any{"off": []string{"device_status"}}, 200, nil)
	fc.Advance(presence.Cooldown)
	down(cl)
	fc.Advance(11 * time.Minute)
	if auditCount(h, presence.EventOffline, res) != 2 {
		t.Fatal("no second offline notice after the cooldown")
	}
	_ = h.app.Notifier.SendQueued(context.Background())
	if n := len(m.all()) - base; n != 2 {
		t.Fatalf("opted-out admin got %d presence e-mails, want the 2 from before", n)
	}

	// Switching off stops the notices.
	h.do("PATCH", "/api/v1/devices/"+id+"/alerts", map[string]any{"notify_online": false, "notify_offline": false}, 200, &dev)
	fc.Advance(presence.Cooldown)
	cl = up()
	down(cl)
	fc.Advance(time.Hour)
	if auditCount(h, presence.EventOffline, res) != 2 || auditCount(h, presence.EventOnline, res) != 1 {
		t.Fatal("notices with the switches off")
	}
}
