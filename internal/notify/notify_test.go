package notify

// @feature:notifications

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
)

type sent struct{ to, subject, body, html string }

type fakeMailer struct {
	mu   sync.Mutex
	msgs []sent
}

func (f *fakeMailer) Send(_ context.Context, to, subject, body, html string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgs = append(f.msgs, sent{to, subject, body, html})
	return nil
}

func newN(now *time.Time) (*Notifier, *fakeMailer) {
	m := &fakeMailer{}
	n := &Notifier{
		Mailer:     m,
		Recipients: func(cat string) []string { return []string{"ada@example.com"} },
		PublicURL:  func() string { return "https://rh.example.com" },
		Describe:   func(r string) string { return "Ada laptop (" + r + ")" },
		Now:        func() time.Time { return *now },
	}
	return n, m
}

func TestMessageRefusesHeaderInjection(t *testing.T) {
	if _, err := Message("RemoteHound <rh@example.com>", "ada@example.com", "hi\r\nBcc: x@evil.example", "body", "", time.Now()); err == nil {
		t.Fatal("CRLF in the subject was accepted")
	}
	if _, err := Message("RemoteHound <rh@example.com>", "ada@example.com\nBcc: x@evil.example", "s", "b", "", time.Now()); err == nil {
		t.Fatal("LF in the recipient was accepted")
	}
	m, err := Message("RemoteHound <rh@example.com>", "ada@example.com", "Gerät beigetreten", "a\nb", "", time.Now())
	if err != nil || !strings.Contains(string(m), "Subject: =?utf-8?q?") || !strings.Contains(string(m), "a\r\nb\r\n") || !strings.Contains(string(m), "Auto-Submitted: auto-generated") {
		t.Fatalf("message: %v\n%s", err, m)
	}
}

func TestNewDeviceSendsOneEMailWithTheDeviceAndALink(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.OnAudit(audit.Event{Event: "enrollment.redeem", Outcome: audit.Success, Resource: "device:dev_ada", Attrs: map[string]any{"method": "script", "client_ip": "203.0.113.7"}})
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != 1 {
		t.Fatalf("got %d e-mails", len(m.msgs))
	}
	got := m.msgs[0]
	if got.to != "ada@example.com" || !strings.Contains(got.subject, "New device joined: Ada laptop (device:dev_ada)") ||
		!strings.Contains(got.body, "From: 203.0.113.7") || !strings.Contains(got.body, "https://rh.example.com/devices/dev_ada") ||
		!strings.Contains(got.body, "https://rh.example.com/profile") {
		t.Fatalf("e-mail: %+v", got)
	}
	// Failures do not send instant mail.
	n.OnAudit(audit.Event{Event: "device.create", Outcome: audit.Failure, Resource: "device:x"})
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != 1 {
		t.Fatal("a failed event was mailed")
	}
}

// A device a provisioning code enrolled (ADR-0011) names the code, what is
// left of it and the entries it replaced: unattended, so admins must notice.
//
// @feature:provisioning
func TestProvisionedDeviceMailNamesTheCodeAndReplacedEntries(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.OnAudit(audit.Event{Event: "enrollment.redeem", Outcome: audit.Success, Resource: "device:dev_ada", Attrs: map[string]any{
		"client_ip": "203.0.113.7", "provisioning_code": "prv_x", "provisioning_label": "AVD hosts", "uses_left": 4,
		"replaced": []any{"dev_old1", "dev_old2"}, "replaced_names": []any{"avd-0", "avd-0 (old)"}}})
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != 1 {
		t.Fatalf("got %d e-mails", len(m.msgs))
	}
	b := m.msgs[0].body
	for _, want := range []string{`provisioning code "AVD hosts"`, "Provisioning code: AVD hosts", "Enrollments left: 4", "Replaced (deleted): avd-0, avd-0 (old)", "revoke the provisioning code"} {
		if !strings.Contains(b, want) {
			t.Errorf("body lacks %q:\n%s", want, b)
		}
	}
}

// Entries a pool trim deleted (keep newest N, ADR-0011 addendum) are listed
// like replaced ones, with the pool size.
//
// @feature:provisioning
func TestProvisionedDeviceMailNamesTrimmedPoolEntries(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.OnAudit(audit.Event{Event: "enrollment.redeem", Outcome: audit.Success, Resource: "device:dev_ada", Attrs: map[string]any{
		"provisioning_code": "prv_x", "provisioning_label": "AVD hosts", "uses_left": 90,
		"trimmed": []any{"dev_a", "dev_b"}, "trimmed_names": []any{"avdh1a2b", "avdh3c4d"}, "keep_newest": 3}})
	if err := n.SendQueued(context.Background()); err != nil || len(m.msgs) != 1 {
		t.Fatalf("e-mails %d, %v", len(m.msgs), err)
	}
	b := m.msgs[0].body
	if !strings.Contains(b, "Removed from the pool (deleted): avdh1a2b, avdh3c4d (keeps the newest 3)") || strings.Contains(b, "Replaced (deleted)") {
		t.Fatalf("body:\n%s", b)
	}
}

// Only a knock from a new address is mailed; the firewall says which ones are
// known. However long ago it was, a known address stays quiet.
func TestOnlyAKnockFromANewAddressIsMailed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	knock := func(addr string, known bool) {
		n.OnAudit(audit.Event{Event: "firewall.knock_open", Outcome: audit.Success, Resource: "knock:kn_ada",
			Attrs: map[string]any{"addr": addr, "profiles": []string{"tunnel"}, "known_addr": known}})
		_ = n.SendQueued(context.Background())
	}
	knock("198.51.100.5", false)
	if len(m.msgs) != 1 || !strings.Contains(m.msgs[0].subject, "198.51.100.5") {
		t.Fatalf("e-mails: %+v", m.msgs)
	}
	for i := 0; i < 10; i++ {
		now = now.Add(7 * time.Hour)
		knock("198.51.100.5", true)
	}
	if len(m.msgs) != 1 {
		t.Fatalf("a known address was mailed: %+v", m.msgs[1:])
	}
	knock("203.0.113.9", false)
	if len(m.msgs) != 2 || !strings.Contains(m.msgs[1].subject, "203.0.113.9") {
		t.Fatalf("a new address was not mailed: %+v", m.msgs)
	}
}

// A device's own knock credential (auto-knock) is part of its enrollment: no
// mail of its own, so repeated install-over-SSH fetches cannot spend the budget.
func TestAutoKnockCredentialIsNotMailed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	for i := 0; i < 30; i++ {
		n.OnAudit(audit.Event{Event: "firewall.knock_create", Outcome: audit.Success, Resource: "knock:kn_auto" + strconv.Itoa(i),
			Attrs: map[string]any{"device_id": "dev_ada", "profiles": []string{"tunnel"}, "auto": true}})
	}
	n.OnAudit(audit.Event{Event: "firewall.knock_create", Outcome: audit.Success, Resource: "knock:kn_manual", UserEmail: "ada@example.com",
		Attrs: map[string]any{"profiles": []string{"tunnel"}}})
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != 1 || !strings.Contains(m.msgs[0].subject, "Knock command created") || !strings.Contains(m.msgs[0].body, "By: ada@example.com") {
		t.Fatalf("e-mails: %+v", m.msgs)
	}
}

func TestBurstsAreFoldedIntoTheDigest(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	for i := 0; i < instantPerHour+15; i++ {
		n.OnAudit(audit.Event{Event: "firewall.entry_create", Outcome: audit.Success, Resource: "firewall_entry:" + strconv.Itoa(i), Attrs: map[string]any{"cidr": "203.0.113." + strconv.Itoa(i) + "/32"}})
	}
	_ = n.SendQueued(context.Background())
	if len(m.msgs) != instantPerHour {
		t.Fatalf("instant e-mails = %d, want the hourly cap %d", len(m.msgs), instantPerHour)
	}
	if err := n.Digest(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := m.msgs[len(m.msgs)-1]
	if !strings.Contains(last.subject, "Security digest") || !strings.Contains(last.body, "Events not mailed one by one") || !strings.Contains(last.body, ": 15 (firewall 15)") {
		t.Fatalf("digest: %+v", last)
	}
}

// A thief's passkey must be noticed before it is old enough to open SSH
// sessions (ADR-0012): its owner is told at once, also when they are no admin
// or opted out, and other events cannot use up the budget first.
func TestAnAddedPasskeyIsMailedToItsOwner(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	for i := range instantPerHour + 5 {
		n.OnAudit(audit.Event{Event: "device.create", Outcome: audit.Success, Resource: "device:dev_" + strconv.Itoa(i)})
	}
	_ = n.SendQueued(context.Background())
	m.msgs = nil
	add := func(owner string) {
		n.OnAudit(audit.Event{Event: "passkey.register", Outcome: audit.Success, Resource: "passkey:pk_1", UserEmail: owner, ClientAddress: "198.51.100.5",
			Attrs: map[string]any{"name": "Work laptop"}})
		_ = n.SendQueued(context.Background())
	}
	// Someone adding and deleting their own passkeys, while the queue is full.
	for range instantPerHour + 5 {
		n.OnAudit(audit.Event{Event: "passkey.register", Outcome: audit.Success, Resource: "passkey:pk_x", UserEmail: "mallory@example.com"})
	}
	if len(n.queue) != instantPerHour {
		t.Fatalf("one account queued %d, want its budget of %d", len(n.queue), instantPerHour)
	}
	for len(n.queue) < maxQueue {
		n.queue = append(n.queue, n.queue[0])
	}
	n.OnAudit(audit.Event{Event: "passkey.register", Outcome: audit.Success, Resource: "passkey:pk_1", UserEmail: "victim@example.com"})
	if len(n.queue) != maxQueue+1 {
		t.Fatal("another account's passkeys, or a full queue, hid this one")
	}
	n.queue = nil
	add("op@example.com")
	if len(m.msgs) != 2 || m.msgs[0].to != "ada@example.com" || m.msgs[1].to != "op@example.com" {
		t.Fatalf("want the admin and the owner: %+v", m.msgs)
	}
	for _, x := range m.msgs {
		if !strings.Contains(x.subject, "Passkey added for op@example.com") || !strings.Contains(x.body, "198.51.100.5") || !strings.Contains(x.body, "Work laptop") {
			t.Fatalf("e-mail: %+v", x)
		}
	}
	if strings.Contains(m.msgs[1].body, "you are a RemoteHound admin") {
		t.Fatal("the owner is told they are an admin")
	}
	m.msgs = nil
	add("ada@example.com") // an admin's own: once
	n.Recipients = func(string) []string { return nil }
	add("ada@example.com") // and after opting out
	if len(m.msgs) != 2 || m.msgs[0].to != "ada@example.com" || m.msgs[1].to != "ada@example.com" {
		t.Fatalf("admin's own passkeys: %+v", m.msgs)
	}
}

func TestDigestOnlyWhenSomethingHappened(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	var c Counters
	n.Counters = func() Counters { return c }
	_ = n.Digest(context.Background())
	if len(m.msgs) != 0 {
		t.Fatal("an empty digest was sent")
	}
	// Two failed sign-ins: below the threshold, no e-mail.
	for i := 0; i < 2; i++ {
		n.OnAudit(audit.Event{Event: "auth.login", Outcome: audit.Failure, ClientAddress: "192.0.2.1"})
	}
	_ = n.Digest(context.Background())
	if len(m.msgs) != 0 {
		t.Fatal("background noise produced a digest")
	}
	// Forged knocks and a refused knock: e-mail with counts and top sources.
	c = Counters{KnockJunk: 40, TopKnockSources: map[string]int64{"192.0.2.66": 30, "192.0.2.67": 10}, BlockedPackets: map[string]int64{"tunnel": 0}}
	n.OnAudit(audit.Event{Event: "firewall.knock_refused", Outcome: audit.Denied, Resource: "knock:kn_ada", Attrs: map[string]any{"addr": "203.0.113.99", "reason": "replay"}})
	_ = n.Digest(context.Background())
	if len(m.msgs) != 1 {
		t.Fatalf("digest not sent: %+v", m.msgs)
	}
	b := m.msgs[0].body
	for _, want := range []string{"Refused knocks", "203.0.113.99 ×1", "Junk knock datagrams", "192.0.2.66 ×30", "https://rh.example.com/audit"} {
		if !strings.Contains(b, want) {
			t.Errorf("digest lacks %q:\n%s", want, b)
		}
	}
	// A couple of wrong-port knocks (a device whose first datagram was lost)
	// are not worth an e-mail on their own.
	c = Counters{KnockJunk: 40, KnockMisses: knockMissAlarm - 1, BlockedPackets: map[string]int64{"tunnel": 2},
		TopKnockMisses: map[string]int64{"198.51.100.7 (Ada laptop)": knockMissAlarm - 1}}
	_ = n.Digest(context.Background())
	if len(m.msgs) != 1 {
		t.Fatalf("a few wrong-port knocks and blocked packets were mailed: %+v", m.msgs[1:])
	}
	// More of them are, naming the source and whose knock it was.
	c.KnockMisses += knockMissAlarm
	c.TopKnockMisses = map[string]int64{"203.0.113.9 (Ada laptop)": knockMissAlarm}
	_ = n.Digest(context.Background())
	if len(m.msgs) != 2 || !strings.Contains(m.msgs[1].body, "Wrong-port knock datagrams for a real knock command: 5") ||
		!strings.Contains(m.msgs[1].body, "203.0.113.9 (Ada laptop) ×5") {
		t.Fatalf("wrong-port spray: %+v", m.msgs[1:])
	}
	// Blocked packets: a jump over the alarm threshold is mailed on its own.
	c = Counters{KnockJunk: 40, KnockMisses: c.KnockMisses, BlockedPackets: map[string]int64{"tunnel": blockedAlarm + 10}}
	_ = n.Digest(context.Background())
	if len(m.msgs) != 3 || !strings.Contains(m.msgs[2].body, "Packets blocked (or that would be, in monitor mode) on tunnel: 508") {
		t.Fatalf("blocked spike: %+v", m.msgs)
	}
}

func TestNotConfiguredDoesNothing(t *testing.T) {
	n := &Notifier{}
	n.OnAudit(audit.Event{Event: "enrollment.redeem", Outcome: audit.Success})
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := n.Test(context.Background(), "ada@example.com"); err == nil {
		t.Fatal("test e-mail without SMTP must fail clearly")
	}
}

// ---- real SMTP exchange --------------------------------------------------------

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

// smtpServer is a minimal submission server: STARTTLS (optional), AUTH PLAIN, one message.
func smtpServer(t *testing.T, offerTLS bool, cert tls.Certificate) (port int, got chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got = make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var conn net.Conn = c
		rd := bufio.NewReader(conn)
		w := func(s string) { conn.Write([]byte(s + "\r\n")) }
		w("220 localhost ESMTP test")
		tlsOn := false
		var data strings.Builder
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(cmd, "EHLO"):
				if offerTLS && !tlsOn {
					w("250-localhost\r\n250 STARTTLS")
				} else {
					w("250-localhost\r\n250 AUTH PLAIN")
				}
			case cmd == "STARTTLS":
				w("220 go ahead")
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
				if tc.Handshake() != nil {
					return
				}
				conn, rd, tlsOn = tc, bufio.NewReader(tc), true
			case strings.HasPrefix(cmd, "AUTH PLAIN"):
				w("235 ok")
			case strings.HasPrefix(cmd, "MAIL FROM"), strings.HasPrefix(cmd, "RCPT TO"):
				w("250 ok")
			case cmd == "DATA":
				w("354 send")
				for {
					l, err := rd.ReadString('\n')
					if err != nil {
						return
					}
					if l == ".\r\n" {
						break
					}
					data.WriteString(l)
				}
				w("250 queued")
				got <- data.String()
			case cmd == "QUIT":
				w("221 bye")
				return
			default:
				w("500 what")
			}
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, got
}

func TestSMTPSendsOverSTARTTLS(t *testing.T) {
	cert, pool := selfSigned(t)
	port, got := smtpServer(t, true, cert)
	m := &SMTP{Host: "localhost", Port: port, User: "rh", Password: "pw", From: "RemoteHound <rh@example.com>", RootCAs: pool, Timeout: 5 * time.Second}
	if err := m.Send(context.Background(), "ada@example.com", "Hello", ".leading dot\nsecond", ""); err != nil {
		t.Fatal(err)
	}
	data := <-got
	if !strings.Contains(data, "Subject: Hello") || !strings.Contains(data, "To: ada@example.com") || !strings.Contains(data, "..leading dot") {
		t.Fatalf("message on the wire:\n%s", data)
	}
}

func TestSMTPRefusesClearText(t *testing.T) {
	cert, _ := selfSigned(t)
	port, _ := smtpServer(t, false, cert)
	m := &SMTP{Host: "localhost", Port: port, User: "rh", Password: "pw", From: "RemoteHound <rh@example.com>", Timeout: 5 * time.Second}
	err := m.Send(context.Background(), "ada@example.com", "Hello", "x", "")
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("sent without TLS: %v", err)
	}
}

// ADR-0020 §5: every public link is mailed to admins at once, and the
// security digest names how many are live.
//
// @feature:devices
func TestPublicLinksAreMailedAndCounted(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	live := 0
	n.LivePublicLinks = func() int { return live }
	n.OnAudit(audit.Event{Event: "service.public_create", Outcome: audit.Success, Resource: "device:dev_ada", UserEmail: "bo@example.com",
		ClientAddress: "198.51.100.5", Attrs: map[string]any{"link": "pub_1", "service_name": "Home Assistant", "expires_at": now.Add(24 * time.Hour)}})
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != 1 {
		t.Fatalf("got %d e-mails", len(m.msgs))
	}
	got := m.msgs[0]
	if !strings.Contains(got.subject, "Public link made: Ada laptop") || !strings.Contains(got.body, "Home Assistant") ||
		!strings.Contains(got.body, "bo@example.com") || !strings.Contains(got.body, "https://rh.example.com/devices/dev_ada?tab=services") {
		t.Fatalf("e-mail: %+v", got)
	}
	// A revoke is counted in the digest (no alarm on its own); a digest that
	// goes out names the live links.
	live = 2
	n.OnAudit(audit.Event{Event: "service.public_revoke", Outcome: audit.Success, Resource: "device:dev_ada"})
	_ = n.Digest(context.Background())
	if len(m.msgs) != 1 {
		t.Fatal("a revoke alone sent a digest")
	}
	n.OnAudit(audit.Event{Event: "service.public_revoke", Outcome: audit.Success, Resource: "device:dev_ada"})
	for range 3 {
		n.OnAudit(audit.Event{Event: "auth.login", Outcome: audit.Failure, ClientAddress: "192.0.2.1"})
	}
	_ = n.Digest(context.Background())
	if len(m.msgs) != 2 || !strings.Contains(m.msgs[1].body, "Public links revoked") || !strings.Contains(m.msgs[1].body, "Public links live now: 2") {
		t.Fatalf("digest: %+v", m.msgs[1:])
	}
	// Live links alone send no digest.
	_ = n.Digest(context.Background())
	if len(m.msgs) != 2 {
		t.Fatal("a digest was sent for live links alone")
	}
}

// ADR-0021 5b: a changed web page certificate is mailed to admins at once.
//
// @feature:devices
func TestWebCertificateChangeIsMailed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.OnAudit(audit.Event{Event: "service.cert_changed", Outcome: audit.Success, Resource: "device:dev_ada",
		Attrs: map[string]any{"service": "svc_1", "remembered": "aa:bb", "fingerprint": "cc:dd"}})
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != 1 || !strings.Contains(m.msgs[0].subject, "certificate changed: Ada laptop") || !strings.Contains(m.msgs[0].body, "cc:dd") ||
		!strings.Contains(m.msgs[0].body, "Accept the new certificate") || !strings.HasPrefix(m.msgs[0].subject, "🔏") ||
		strings.Contains(m.msgs[0].subject, "🔗") {
		t.Fatalf("e-mail: %+v", m.msgs)
	}
	// Records the device layer marks mail false (a restore, or one more
	// change within 10 minutes) send nothing.
	n.OnAudit(audit.Event{Event: "service.cert_changed", Outcome: audit.Success, Resource: "device:dev_ada",
		Attrs: map[string]any{"service": "svc_1", "remembered": "aa:bb", "fingerprint": "ee:ff", "mail": false}})
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != 1 {
		t.Fatalf("mail false sent %d e-mails", len(m.msgs)-1)
	}
	// ...but a change not mailed is counted in the security digest.
	now = now.Add(25 * time.Hour)
	if err := n.Digest(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.msgs) != 2 {
		t.Fatalf("no digest for a change that was not mailed: %d e-mails", len(m.msgs))
	}
}

// ADR-0021 5c: an issued SSH certificate is mailed to its owner and the
// admins at once.
//
// @feature:passkeys
func TestSSHCertificateIssueIsMailed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n, m := newN(&now)
	n.OnAudit(audit.Event{Event: "user.ssh_cert_issue", Outcome: audit.Success, Resource: "user:usr_bo", UserEmail: "bo@example.com",
		ClientAddress: "198.51.100.5", Attrs: map[string]any{"serial": "1234", "fingerprint": "SHA256:abc", "valid_before": now.Add(8 * time.Hour)}})
	if err := n.SendQueued(context.Background()); err != nil {
		t.Fatal(err)
	}
	to := map[string]bool{}
	for _, msg := range m.msgs {
		to[msg.to] = true
		if !strings.Contains(msg.subject, "SSH certificate issued: bo@example.com") || !strings.Contains(msg.body, "1234") {
			t.Fatalf("e-mail: %+v", msg)
		}
	}
	if !to["bo@example.com"] || !to["ada@example.com"] {
		t.Fatalf("sent to %v", to)
	}
}
