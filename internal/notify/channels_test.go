package notify

// Push/chat channels: payload formats, the SSRF guard, no secret in errors
// or logs, URL validation, category routing and the shared hourly cap.
//
// @feature:notifications

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jchirayath/remotehound/internal/core/audit"
	"github.com/jchirayath/remotehound/internal/model"
)

type captured struct {
	url, ctype, title, auth string
	body                    []byte
}

type fakeDoer struct {
	mu     sync.Mutex
	reqs   []captured
	status int
	err    error
}

func (f *fakeDoer) Do(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, captured{r.URL.String(), r.Header.Get("Content-Type"), r.Header.Get("Title"), r.Header.Get("Authorization"), b})
	if f.err != nil {
		return nil, f.err
	}
	st := f.status
	if st == 0 {
		st = 200
	}
	return &http.Response{StatusCode: st, Body: io.NopCloser(strings.NewReader("ok"))}, nil
}

func TestChannelPayloadFormats(t *testing.T) {
	f := &fakeDoer{}
	ctx := context.Background()
	for _, c := range []Channel{
		{ID: "a", Kind: model.ChannelNtfy, URL: "https://ntfy.sh/rh-ada", Token: "tk_123"},
		{ID: "b", Kind: model.ChannelWebhook, Format: model.FormatSlack, URL: "https://hooks.slack.com/services/T/B/s3cret"},
		{ID: "c", Kind: model.ChannelWebhook, Format: model.FormatTeams, URL: "https://example.webhook.office.com/x"},
		{ID: "d", Kind: model.ChannelWebhook, Format: model.FormatDiscord, URL: "https://discord.com/api/webhooks/1/abc"},
	} {
		if err := c.send(ctx, f, "New device joined: Ada laptop\r\nInjected: x", "Device: Ada laptop\nFrom: 203.0.113.7"); err != nil {
			t.Fatal(err)
		}
	}
	ntfy := f.reqs[0]
	if ntfy.ctype != "text/plain; charset=utf-8" || ntfy.auth != "Bearer tk_123" || strings.ContainsAny(ntfy.title, "\r\n") ||
		!strings.HasPrefix(ntfy.title, "New device joined: Ada laptop") || !strings.Contains(string(ntfy.body), "From: 203.0.113.7") {
		t.Fatalf("ntfy: %+v %s", ntfy, ntfy.body)
	}
	var slack map[string]string
	if json.Unmarshal(f.reqs[1].body, &slack) != nil || !strings.HasPrefix(slack["text"], "*New device joined") || f.reqs[1].auth != "" {
		t.Fatalf("slack: %s", f.reqs[1].body)
	}
	var teams map[string]string
	if json.Unmarshal(f.reqs[2].body, &teams) != nil || teams["@type"] != "MessageCard" || teams["@context"] != "https://schema.org/extensions" ||
		!strings.HasPrefix(teams["title"], "New device joined") || !strings.Contains(teams["text"], "Device: Ada laptop\n\nFrom") {
		t.Fatalf("teams: %s", f.reqs[2].body)
	}
	var discord map[string]string
	if json.Unmarshal(f.reqs[3].body, &discord) != nil || !strings.HasPrefix(discord["content"], "**New device joined") {
		t.Fatalf("discord: %s", f.reqs[3].body)
	}
	// Long bodies are cut to what each service accepts.
	long := strings.Repeat("é", 5000)
	_ = Channel{Kind: model.ChannelWebhook, Format: model.FormatDiscord, URL: "https://discord.com/api/webhooks/1/abc"}.send(ctx, f, "s", long)
	_ = json.Unmarshal(f.reqs[4].body, &discord)
	if len(discord["content"]) > 2000 {
		t.Fatalf("discord content is %d bytes", len(discord["content"]))
	}
}

func TestChannelErrorsNeverCarryTheSecret(t *testing.T) {
	c := Channel{Kind: model.ChannelWebhook, Format: model.FormatSlack, URL: "https://hooks.slack.com/services/T0/B0/s3cretpart"}
	err := c.send(context.Background(), &fakeDoer{status: 403}, "s", "b")
	if err == nil || !strings.Contains(err.Error(), "hooks.slack.com answered HTTP 403") || strings.Contains(err.Error(), "s3cretpart") {
		t.Fatalf("err: %v", err)
	}
	err = c.send(context.Background(), &fakeDoer{err: errors.New(`Post "https://hooks.slack.com/services/T0/B0/s3cretpart": dial tcp: refused`)}, "s", "b")
	if err == nil || strings.Contains(err.Error(), "s3cretpart") {
		t.Fatalf("err leaks the URL: %v", err)
	}
}

// The real channel client refuses private destinations after DNS (SSRF
// guard): a test server on 127.0.0.1 is never reached.
func TestChannelHTTPRefusesPrivateAddresses(t *testing.T) {
	hit := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer srv.Close()
	c := Channel{Kind: model.ChannelWebhook, Format: model.FormatSlack, URL: srv.URL + "/services/T/B/secret"}
	err := c.send(context.Background(), NewChannelHTTP(), "s", "b")
	if err == nil || hit || !strings.Contains(err.Error(), "private address") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("err = %v, hit = %v", err, hit)
	}
}

func TestValidateChannelURL(t *testing.T) {
	for _, ok := range []string{"https://ntfy.sh/rh-ada", "https://hooks.slack.com/services/T/B/x", "https://203.0.113.10:8443/hook"} {
		if _, err := ValidateChannelURL(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://ntfy.sh/x", "https://127.0.0.1/x", "https://10.0.0.5/x", "https://169.254.169.254/latest", "https://[::1]/x",
		"https://localhost/x", "https://intranet/x", "https://svc.internal/x", "https://box.local/x", "https://user:pw@ntfy.sh/x",
		"https://ntfy.sh/x#frag", "ftp://ntfy.sh/x", "not a url", "https://" + strings.Repeat("a", 2050) + ".com/"} {
		if _, err := ValidateChannelURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if !ValidToken("tk_AbC-123") || ValidToken("has space") || ValidToken("line\nbreak") || ValidToken(strings.Repeat("a", 257)) {
		t.Error("token validation")
	}
}

// A port outside 1-65535, or one that is not a number, is refused.
func TestValidateChannelURLPorts(t *testing.T) {
	for _, ok := range []string{"https://ntfy.sh:1/x", "https://ntfy.sh:65535/x", "https://ntfy.sh:443/x", "https://203.0.113.10:8443/hook"} {
		if _, err := ValidateChannelURL(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"https://ntfy.sh:0/x", "https://ntfy.sh:65536/x", "https://ntfy.sh:99999/x", "https://ntfy.sh:00000/x",
		"https://ntfy.sh:-1/x", "https://ntfy.sh:abc/x", "https://ntfy.sh:44 3/x",
		"https://203.0.113.10:0/hook", "https://203.0.113.10:65536/hook", "https://[2001:db8::1]:0/hook"} {
		if _, err := ValidateChannelURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestChannelsGetTheSameEventsAndCap(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeDoer{}
	n := &Notifier{HTTP: f, PublicURL: func() string { return "https://rh.example.com" }, Now: func() time.Time { return now }}
	if n.Configured() {
		t.Fatal("configured with nothing set up")
	}
	n.SetChannels([]Channel{
		{ID: "all", Kind: model.ChannelNtfy, URL: "https://ntfy.sh/all"},
		{ID: "sec", Kind: model.ChannelWebhook, Format: model.FormatSlack, URL: "https://hooks.slack.com/s", Categories: []string{CatSecurity}},
	})
	if !n.Configured() || n.EmailConfigured() {
		t.Fatal("channels alone should configure notifications, not e-mail")
	}
	for i := 0; i < instantPerHour+3; i++ {
		n.OnAudit(audit.Event{Event: "enrollment.redeem", Outcome: audit.Success, Resource: "device:dev_" + strconv.Itoa(i)})
	}
	_ = n.SendQueued(context.Background())
	if len(f.reqs) != instantPerHour {
		t.Fatalf("channel messages = %d, want the shared cap %d (only the 'all' channel takes devices)", len(f.reqs), instantPerHour)
	}
	for _, r := range f.reqs {
		if !strings.Contains(r.url, "ntfy.sh/all") {
			t.Fatalf("a devices event reached the security-only channel: %s", r.url)
		}
	}
	_ = n.Digest(context.Background())
	if len(f.reqs) != instantPerHour+2 { // the digest (folded events) to both channels
		t.Fatalf("after the digest: %d requests", len(f.reqs))
	}
	if st := n.ChannelStats("sec"); st.Sent != 1 || st.Failed != 0 {
		t.Fatalf("stats: %+v", st)
	}
	f.status = 500
	if err := n.TestChannel(context.Background(), Channel{ID: "sec", Kind: model.ChannelWebhook, Format: model.FormatSlack, URL: "https://hooks.slack.com/s"}); err == nil {
		t.Fatal("a failed test reported success")
	}
	if st := n.ChannelStats("sec"); st.Failed != 1 || !strings.Contains(st.LastError, "HTTP 500") {
		t.Fatalf("stats: %+v", st)
	}
}

type fakeSealer struct{}

func (fakeSealer) Seal(p, aad string) (string, error) { return aad + "|" + p, nil }
func (fakeSealer) Open(s, aad string) (string, error) {
	p, ok := strings.CutPrefix(s, aad+"|")
	if !ok {
		return "", errors.New("wrong aad")
	}
	return p, nil
}

func TestOpenChannelsBindsSecretsToTheChannel(t *testing.T) {
	stored := map[string]*model.NotifyChannel{
		"nch_a": {Meta: model.Meta{ID: "nch_a"}, Kind: model.ChannelNtfy, URLSealed: ChannelURLAAD("nch_a") + "|https://ntfy.sh/a", TokenSealed: ChannelTokenAAD("nch_a") + "|tk"},
		"nch_b": {Meta: model.Meta{ID: "nch_b"}, Kind: model.ChannelNtfy, URLSealed: ChannelURLAAD("nch_a") + "|https://ntfy.sh/a"}, // swapped in from another channel
	}
	got, errs := OpenChannels(stored, fakeSealer{})
	if len(got) != 1 || got[0].URL != "https://ntfy.sh/a" || got[0].Token != "tk" || len(errs) != 1 {
		t.Fatalf("opened %+v, errors %v", got, errs)
	}
}
