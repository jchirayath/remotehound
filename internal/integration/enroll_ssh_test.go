package integration

// Script-free enrollment over SSH (ADR-0005), end to end through the real app:
// the code is the SSH username, attended codes make keyless one-session
// devices, persistent codes bind the key the client proves.
//
// @kind:integration
// @feature:enroll @feature:devices

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jchirayath/remotehound/internal/enroll"
	"github.com/jchirayath/remotehound/internal/model"
)

type sshEnroll struct {
	ID     string `json:"id"`
	Code   string `json:"code"`
	Mode   string `json:"mode"`
	State  string `json:"state"`
	Device string `json:"device_id"`
	Unix   string `json:"command_unix"`
	Win    string `json:"command_windows"`
	SSH    struct {
		Unix        string `json:"unix"`
		Windows     string `json:"windows"`
		Fingerprint string `json:"host_key_fingerprint"`
	} `json:"ssh"`
}

// sshReady points the public SSH host/port at the test tunnel listener.
func sshReady(t *testing.T, h *harness) {
	t.Helper()
	var st struct {
		Data struct {
			ETag string `json:"etag"`
		}
	}
	h.do("GET", "/api/v1/settings", nil, 200, &st)
	h.do("PATCH", "/api/v1/settings", map[string]any{"ssh_public_host": "127.0.0.1",
		"ssh_public_port": h.app.Tunnel.Addr().(*net.TCPAddr).Port}, 200, nil, "If-Match", st.Data.ETag)
}

func createCode(t *testing.T, h *harness, body map[string]any) sshEnroll {
	t.Helper()
	var r struct{ Data sshEnroll }
	h.do("POST", "/api/v1/enrollments", body, 201, &r)
	return r.Data
}

func getCode(t *testing.T, h *harness, id string) sshEnroll {
	t.Helper()
	var r struct{ Data sshEnroll }
	h.do("GET", "/api/v1/enrollments/"+id, nil, 200, &r)
	return r.Data
}

func sshDial(h *harness, user string, signer ssh.Signer) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{User: user, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(h.app.Tunnel.HostKey()), Timeout: 3 * time.Second}
	if signer != nil {
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	}
	return ssh.Dial("tcp", h.app.Tunnel.Addr().String(), cfg)
}

// sayHello requests forwards (held until hello), runs hello and returns the
// server's status text.
func sayHello(t *testing.T, c *ssh.Client, cmd string, ports ...string) string {
	t.Helper()
	for _, p := range ports {
		go func() {
			if ln, err := c.Listen("tcp", "localhost:"+p); err == nil {
				go func() {
					for {
						conn, err := ln.Accept()
						if err != nil {
							return
						}
						conn.Close()
					}
				}()
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := sess.StdoutPipe()
	if err := sess.Start(cmd); err != nil {
		t.Fatalf("hello refused: %v", err)
	}
	var b strings.Builder
	sc := bufio.NewScanner(out)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for sc.Scan() {
			b.WriteString(sc.Text() + "\n")
			if strings.Contains(sc.Text(), "Keep this window open") || strings.Contains(sc.Text(), "could not") {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	return b.String()
}

func deviceOf(t *testing.T, h *harness, id string) *model.Device {
	t.Helper()
	d := h.app.Devices.Device(id)
	if d == nil {
		t.Fatalf("device %s not created", id)
	}
	return d
}

func TestAttendedCodeOverSSH(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	enr := createCode(t, h, map[string]any{"name": "Alice laptop", "mode": "attended"})
	if enr.Mode != "attended" || enr.Unix != "" || enr.Win != "" {
		t.Fatalf("attended code carries script commands: %+v", enr)
	}
	for _, c := range []string{enr.SSH.Unix, enr.SSH.Windows} {
		if !strings.Contains(c, enr.Code+"@127.0.0.1") || !strings.Contains(c, "StrictHostKeyChecking=yes") ||
			!strings.Contains(c, "ssh-ed25519 ") || strings.Contains(c, "ssh-keygen") {
			t.Fatalf("attended command: %s", c)
		}
	}
	if !strings.HasPrefix(enr.SSH.Fingerprint, "SHA256:") {
		t.Fatalf("fingerprint %q", enr.SSH.Fingerprint)
	}

	// The scripts refuse an attended code, and do not consume it.
	if s := getScript(t, h.srv.URL+"/e/"+enr.Code, "curl/8.6.0"); !strings.Contains(s, "without installing anything") || strings.Contains(s, "__RH_") {
		t.Fatalf("script for an attended code: %.200s", s)
	}
	var prob struct{ Code string }
	h.do("POST", "/api/v1/enroll", map[string]any{"code": enr.Code, "public_key": "ssh-ed25519 AAAA", "os": "linux"}, 400, &prob)
	if prob.Code != "ENROLL_WRONG_METHOD" || getCode(t, h, enr.ID).State != "open" {
		t.Fatalf("redeem of an attended code: %+v", prob)
	}

	c, err := sshDial(h, enr.Code, nil)
	if err != nil {
		t.Fatalf("attended code refused over SSH: %v", err)
	}
	defer c.Close()
	text := sayHello(t, c, "hello v1 os=Linux host=alice-pc", "22")
	if !strings.Contains(text, `connected as "Alice laptop"`) {
		t.Fatalf("status: %q", text)
	}
	got := getCode(t, h, enr.ID)
	if got.State != "used" || got.Device == "" {
		t.Fatalf("code after hello: %+v", got)
	}
	d := deviceOf(t, h, got.Device)
	if d.Transport != model.TransportAttended || d.PublicKey != "" || d.OS != "linux" || d.Hostname != "alice-pc" ||
		len(d.Services) != 1 || d.Services[0].RemotePort != 22 || !strings.HasPrefix(d.ClientVersion, "Go") {
		t.Fatalf("device: %+v", d)
	}
	for i := 0; i < 100 && h.app.Tunnel.ConnectionCode(d.ID) == ""; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	var view struct {
		Data struct {
			ConnectionCode string `json:"connection_code"`
			Online         bool   `json:"online"`
		}
	}
	h.do("GET", "/api/v1/devices/"+d.ID, nil, 200, &view)
	if !view.Data.Online || view.Data.ConnectionCode == "" || !strings.Contains(text, view.Data.ConnectionCode) {
		t.Fatalf("device view %+v, terminal %q", view.Data, text)
	}
	if !auditHas(t, h, "enrollment.redeem", "success") {
		t.Fatal("redeem not audited")
	}

	// Denied: the attended device never logs in again, with or without a key.
	if c2, err := sshDial(h, d.ID, nil); err == nil {
		c2.Close()
		t.Fatal("attended device logged in again (none)")
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	if c2, err := sshDial(h, d.ID, s); err == nil {
		c2.Close()
		t.Fatal("attended device logged in again (key)")
	}
	// Denied: the used code does not work a second time.
	if c3, err := sshDial(h, enr.Code, nil); err == nil {
		c3.Close()
		t.Fatal("used code accepted again")
	}
	// Denied: the keyless device's empty fingerprint is no key to the status endpoint.
	h.do("GET", "/api/v1/enroll/status?device_id="+d.ID+"&fingerprint=", nil, 404, nil)
}

func TestPersistentCodeOverSSHBindsKeyAndReconnects(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	enr := createCode(t, h, map[string]any{"name": "ada-mbp", "expected_os": "macos"})
	if enr.Mode != "persistent" || enr.Unix == "" || !strings.Contains(enr.SSH.Unix, "ssh-keygen -q -t ed25519") ||
		!strings.Contains(enr.SSH.Unix, "-R 5900:localhost:5900") || !strings.Contains(enr.SSH.Windows, "%COMPUTERNAME%") {
		t.Fatalf("persistent code commands: %+v", enr)
	}
	// Denied: a persistent code without a key.
	if c, err := sshDial(h, enr.Code, nil); err == nil {
		c.Close()
		t.Fatal("persistent code accepted without a key")
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	c, err := sshDial(h, enr.Code, signer)
	if err != nil {
		t.Fatalf("persistent code with key refused: %v", err)
	}
	text := sayHello(t, c, "hello v1 os=Darwin host=ada-mbp", "22", "5900")
	c.Close()
	devID := getCode(t, h, enr.ID).Device
	d := deviceOf(t, h, devID)
	if d.Transport != model.TransportManual || d.KeyFingerprint != ssh.FingerprintSHA256(signer.PublicKey()) || len(d.Services) != 2 {
		t.Fatalf("device: %+v", d)
	}
	if !strings.Contains(text, "-i ~/.remotehound/127.0.0.1-") || !strings.Contains(text, devID+"@127.0.0.1 hello v1") ||
		!strings.Contains(text, "-R 22:localhost:22 -R 5900:localhost:5900") {
		t.Fatalf("reconnect command not shown: %q", text)
	}
	// The device logs in again with its key; agent v1 (the watchdog's command) is refused.
	for i := 0; i < 100 && h.app.Tunnel.Online(devID); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	c2, err := sshDial(h, devID, signer)
	if err != nil {
		t.Fatalf("manual device reconnect refused: %v", err)
	}
	defer c2.Close()
	s, _ := c2.NewSession()
	if err := s.Start("agent v1 os=macos"); err == nil {
		t.Fatal("agent v1 accepted from a manual device")
	}
	c3, err := sshDial(h, devID, signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	if text := sayHello(t, c3, "hello v1", "22"); !strings.Contains(text, "Keep this window open") {
		t.Fatalf("reconnect status: %q", text)
	}
}

// oldMacSigner is an RSA key that signs only with ssh-rsa (SHA-1), as Apple's
// OpenSSH 6.2 does (it predates rsa-sha2-*).
func oldMacSigner(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := ssh.NewSignerFromKey(k)
	ms, err := ssh.NewSignerWithAlgorithms(s.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// oldMacConfig is what Apple's OpenSSH 6.2 (built without ECC) can negotiate.
var oldMacConfig = ssh.Config{KeyExchanges: []string{ssh.KeyExchangeDHGEXSHA256}, Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA256}}

// OS X 10.9–10.10 (Apple's OpenSSH 6.2, no ECC) has no ed25519 and no ECDSA:
// the older-Mac command pins the RSA host key and makes an RSA key. The device
// keeps it, reports its Mac facts and reconnects with it.
func TestOlderMacEnrollsWithRSAOverSSH(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	var r struct {
		Data struct {
			ID   string `json:"id"`
			Code string `json:"code"`
			SSH  struct {
				MacLegacy string `json:"mac_legacy"`
			} `json:"ssh"`
		}
	}
	h.do("POST", "/api/v1/enrollments", map[string]any{"name": "ada-old-mbp", "expected_os": "macos"}, 201, &r)
	legacyLine := h.app.Tunnel.LegacyKnownHostsLine("127.0.0.1", h.app.Tunnel.Addr().(*net.TCPAddr).Port)
	if m := r.Data.SSH.MacLegacy; !strings.Contains(m, "echo '"+legacyLine+"'") || !strings.Contains(m, "-t rsa -b 3072 -m PEM") || !strings.Contains(m, "caffeinate -is ssh") {
		t.Fatalf("older-Mac command: %q", m)
	}
	signer := oldMacSigner(t)
	dialLegacy := func(user string) (*ssh.Client, error) {
		return ssh.Dial("tcp", h.app.Tunnel.Addr().String(), &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			Config:            oldMacConfig,
			HostKeyAlgorithms: []string{ssh.KeyAlgoRSA}, HostKeyCallback: ssh.FixedHostKey(h.app.Tunnel.LegacyHostKey()), Timeout: 3 * time.Second})
	}
	c, err := dialLegacy(r.Data.Code)
	if err != nil {
		t.Fatalf("OpenSSH 6.2-style login refused: %v", err)
	}
	text := sayHello(t, c, "hello v1 os=macos host=ada-old-mbp model=MacBookPro11,1 user=ada osver=10.9.5", "22", "5900")
	c.Close()
	devID := getCode(t, h, r.Data.ID).Device
	d := deviceOf(t, h, devID)
	if d.KeyFingerprint != ssh.FingerprintSHA256(signer.PublicKey()) || d.Model != "MacBookPro11,1" || d.ConsoleUser != "ada" || d.OSVersion != "10.9.5" {
		t.Fatalf("device: %+v", d)
	}
	// What the device page reads: the API view, not the stored device.
	var view struct {
		Data struct {
			Model       string `json:"model"`
			ConsoleUser string `json:"console_user"`
			OSVersion   string `json:"os_version"`
		}
	}
	h.do("GET", "/api/v1/devices/"+devID, nil, 200, &view)
	if view.Data.Model != "MacBookPro11,1" || view.Data.ConsoleUser != "ada" || view.Data.OSVersion != "10.9.5" {
		t.Fatalf("API view: %+v", view.Data)
	}
	if !strings.Contains(text, "caffeinate -is ssh -i ~/.remotehound/127.0.0.1-") || !strings.Contains(text, "/id_rsa ") ||
		!strings.Contains(text, "HostKeyAlgorithms=ssh-rsa ") {
		t.Fatalf("reconnect command: %q", text)
	}
	for i := 0; i < 100 && h.app.Tunnel.Online(devID); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	c2, err := dialLegacy(devID)
	if err != nil {
		t.Fatalf("RSA device reconnect refused: %v", err)
	}
	defer c2.Close()
	if text := sayHello(t, c2, "hello v1 user=root", "22"); !strings.Contains(text, "Keep this window open") {
		t.Fatalf("reconnect status: %q", text)
	}
	for i := 0; i < 100 && deviceOf(t, h, devID).ConsoleUser != "root"; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if d := deviceOf(t, h, devID); d.ConsoleUser != "root" || d.Model != "MacBookPro11,1" {
		t.Fatalf("facts after reconnect: %+v", d)
	}
}

// Denied: the scripts always make ed25519 keys, so the HTTP redeem keeps
// refusing RSA — only a typed login (which proves the key) may bring one.
func TestScriptEnrollStillRefusesRSA(t *testing.T) {
	h := start(t)
	var r struct{ Data sshEnroll }
	h.do("POST", "/api/v1/enrollments", map[string]any{"name": "x"}, 201, &r)
	pub := oldMacSigner(t).PublicKey()
	var prob struct {
		Code string `json:"code"`
	}
	h.do("POST", "/api/v1/enroll", map[string]any{"code": r.Data.Code, "public_key": string(ssh.MarshalAuthorizedKey(pub)), "hostname": "x", "os": "macos",
		"services": []map[string]any{{"kind": "ssh", "remote_port": 22}}}, 400, &prob)
	if prob.Code != "ENROLL_KEY_INVALID" {
		t.Fatalf("problem code %q", prob.Code)
	}
	// Nor does an admin adding a device by hand.
	prob.Code = ""
	h.do("POST", "/api/v1/devices", map[string]any{"name": "y", "public_key": string(ssh.MarshalAuthorizedKey(pub)), "os": "macos"}, 400, &prob)
	if prob.Code != "ENROLL_KEY_INVALID" {
		t.Fatalf("admin create: problem code %q", prob.Code)
	}
}

// Denied: Mac facts (model, console user) are kept only for a Mac.
func TestMacFactsOnlyFromAMac(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	enr := createCode(t, h, map[string]any{"name": "lin", "expected_os": "linux"})
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	c, err := sshDial(h, enr.Code, signer)
	if err != nil {
		t.Fatal(err)
	}
	sayHello(t, c, "hello v1 os=Linux host=lin model=MacBookPro11,1 user=admin osver=24.04", "22")
	c.Close()
	d := deviceOf(t, h, getCode(t, h, enr.ID).Device)
	if d.Model != "" || d.ConsoleUser != "" || d.OSVersion != "24.04" {
		t.Fatalf("linux device took Mac facts: %+v", d)
	}
}

func TestSSHEnrollWrongOSDoesNotConsumeTheCode(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	enr := createCode(t, h, map[string]any{"mode": "attended", "expected_os": "windows"})
	c, err := sshDial(h, enr.Code, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := sayHello(t, c, "hello v1 os=Linux host=wrong-box")
	c.Close()
	if !strings.Contains(text, "Windows machine") {
		t.Fatalf("reason not shown: %q", text)
	}
	if got := getCode(t, h, enr.ID); got.State != "open" || got.Device != "" {
		t.Fatalf("wrong OS consumed the code: %+v", got)
	}
	if !auditHas(t, h, "enrollment.redeem", "failure") {
		t.Fatal("refusal not audited")
	}
}

// A code whose group was deleted after it was made is refused, by ssh and by
// script, and not consumed: no device lands in a group that no longer exists.
func TestCodeForDeletedGroupIsRefused(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	g := newGroup(t, h, "Gone")
	enr := createCode(t, h, map[string]any{"mode": "attended", "group_id": g})
	script := createCode(t, h, map[string]any{"group_id": g})
	h.do("DELETE", "/api/v1/groups/"+g, nil, 204, nil)

	c, err := sshDial(h, enr.Code, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := sayHello(t, c, "hello v1 os=Linux host=box")
	c.Close()
	if !strings.Contains(text, "group no longer exists") {
		t.Fatalf("reason not shown: %q", text)
	}
	if got := getCode(t, h, enr.ID); got.Device != "" {
		t.Fatalf("an ssh redeem made a device in a deleted group: %+v", got)
	}

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	h.do("POST", "/api/v1/enroll", map[string]any{"code": script.Code, "public_key": string(ssh.MarshalAuthorizedKey(sp)), "hostname": "box", "os": "linux"}, 410, nil)
	if got := getCode(t, h, script.ID); got.State != "open" || got.Device != "" {
		t.Fatalf("a script redeem consumed the code or made a device: %+v", got)
	}
	if !auditHas(t, h, "enrollment.redeem", "failure") {
		t.Fatal("refusal not audited")
	}
}

// Two logins with one code saying hello at once: exactly one device.
func TestConcurrentHelloWithOneCodeMakesOneDevice(t *testing.T) {
	h := start(t)
	sshReady(t, h)
	enr := createCode(t, h, map[string]any{"mode": "attended"})
	var cs []*ssh.Client
	for i := 0; i < 2; i++ {
		c, err := sshDial(h, enr.Code, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		cs = append(cs, c)
	}
	results := make(chan string, 2)
	for _, c := range cs {
		go func() { results <- sayHello(t, c, "hello v1 os=Linux") }()
	}
	ok := 0
	for i := 0; i < 2; i++ {
		if strings.Contains(<-results, "Keep this window open") {
			ok++
		}
	}
	n := 0
	h.app.Store.View(func(x *model.State) {
		for _, d := range x.Devices {
			if d.EnrollmentID == enr.ID {
				n++
			}
		}
	})
	if ok != 1 || n != 1 {
		t.Fatalf("successful hellos = %d, devices = %d; want 1 and 1", ok, n)
	}
}

// SSH code logins spend the same wrong-code budget as /e/{code}.
func TestSSHCodeLoginsShareTheWrongCodeLimit(t *testing.T) {
	h := start(t)
	for i := 0; i < enroll.MissesPerClient; i++ {
		if c, err := sshDial(h, "zzzzzz", nil); err == nil {
			c.Close()
			t.Fatal("wrong code accepted")
		}
	}
	if _, st := h.app.Enroll.Lookup("zzzzzz", "127.0.0.1"); st != "throttled" {
		t.Fatalf("after %d wrong SSH codes: state %q, want throttled", enroll.MissesPerClient, st)
	}
}

func TestEnrollmentModeIsValidated(t *testing.T) {
	h := start(t)
	var prob struct{ Code string }
	h.do("POST", "/api/v1/enrollments", map[string]any{"mode": "forever"}, 400, &prob)
	if prob.Code != "VALIDATION_FAILED" {
		t.Fatalf("%+v", prob)
	}
}
