package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jchirayath/remotehound/internal/core/httpx"
	"github.com/jchirayath/remotehound/internal/model"
)

// Push and chat channels (ADR-0008): ntfy topics and incoming webhooks for
// Slack, Teams and Discord. They get the same events as e-mail, from the same
// queue, so the same caps apply (20 instant messages an hour, the digest at
// most every 15 minutes). Each channel's URL and token are credentials,
// sealed in state.json and only opened here.

// Doer sends an HTTP request (an *httpx.Client; tests use a fake).
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// Sealer seals and opens channel credentials (core/secrets' Set).
type Sealer interface {
	Seal(plain, aad string) (string, error)
	Open(sealed, aad string) (string, error)
}

// ChannelURLAAD and ChannelTokenAAD bind sealed credentials to a channel.
func ChannelURLAAD(id string) string   { return "notify/" + id + "/url" }
func ChannelTokenAAD(id string) string { return "notify/" + id + "/token" }

// MaxChannels bounds the configured channels.
const MaxChannels = 10

// Channel is an opened channel (credentials in memory only).
type Channel struct {
	ID, Kind, Format, Label string
	URL, Token              string
	Categories              []string // empty = all
}

func (c Channel) wants(category string) bool {
	return len(c.Categories) == 0 || slices.Contains(c.Categories, category)
}

// ChannelStat is one channel's delivery health (memory only).
type ChannelStat struct {
	Sent      int64     `json:"sent"`
	Failed    int64     `json:"failed"`
	LastAt    time.Time `json:"last_at"`
	LastError string    `json:"last_error,omitempty"`
}

// NewChannelHTTP is the outbound client for channels: the SSRF guard on (no
// private, loopback, link-local or metadata addresses, after DNS), POST never
// retried (a webhook is not idempotent), and the URL never logged.
func NewChannelHTTP() *httpx.Client {
	return httpx.New(httpx.Options{Timeout: 10 * time.Second, Retries: 1, SecretURLs: true})
}

// ValidateChannelURL checks a channel URL before it is stored: https, a host
// name or a public IP literal, no credentials in it, at most 2048 bytes.
// Names are checked again after DNS by the SSRF guard on every send.
func ValidateChannelURL(raw string) (*url.URL, error) {
	if len(raw) > 2048 || strings.ContainsAny(raw, " \t\r\n") {
		return nil, errors.New("not a valid URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, errors.New("not a valid URL")
	}
	if u.Scheme != "https" {
		return nil, errors.New("the URL must start with https://")
	}
	if u.User != nil {
		return nil, errors.New("put the token in its own field, not in the URL")
	}
	if u.Fragment != "" {
		return nil, errors.New("the URL must not have a #fragment")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if a, err := netip.ParseAddr(host); err == nil {
		if !httpx.PublicAddr(a) {
			return nil, errors.New("private, loopback and link-local addresses are not allowed")
		}
		return u, nil
	}
	if host == "localhost" || !strings.Contains(host, ".") {
		return nil, errors.New("use the public host name of the service")
	}
	for _, suf := range []string{".localhost", ".local", ".internal", ".lan", ".home.arpa"} {
		if strings.HasSuffix(host, suf) {
			return nil, errors.New("private host names are not allowed")
		}
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, errors.New("not a valid port")
		}
	}
	return u, nil
}

// ValidToken reports whether t can be sent as a bearer token (printable
// ASCII, no spaces, at most 256 bytes).
func ValidToken(t string) bool {
	if len(t) > 256 {
		return false
	}
	for _, r := range t {
		if r <= ' ' || r > '~' {
			return false
		}
	}
	return true
}

// OpenChannels opens stored channels. One that cannot be opened is skipped
// (its error is returned for the log).
func OpenChannels(stored map[string]*model.NotifyChannel, o Sealer) ([]Channel, []error) {
	var out []Channel
	var errs []error
	ids := make([]string, 0, len(stored))
	for id := range stored {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		c := stored[id]
		u, err := o.Open(c.URLSealed, ChannelURLAAD(id))
		if err != nil {
			errs = append(errs, fmt.Errorf("channel %s: %w", id, err))
			continue
		}
		tok := ""
		if c.TokenSealed != "" {
			if tok, err = o.Open(c.TokenSealed, ChannelTokenAAD(id)); err != nil {
				errs = append(errs, fmt.Errorf("channel %s token: %w", id, err))
				continue
			}
		}
		out = append(out, Channel{ID: id, Kind: c.Kind, Format: c.Format, Label: c.Label, URL: u, Token: tok,
			Categories: append([]string(nil), c.Categories...)})
	}
	return out, errs
}

// truncate cuts s to at most n bytes on a rune boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// headerText makes s safe for an HTTP header (ntfy's Title): printable,
// no line breaks, ASCII (non-ASCII letters are dropped), at most 200 bytes.
func headerText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 128 && unicode.IsPrint(r) {
			b.WriteRune(r)
		}
	}
	return truncate(strings.TrimSpace(b.String()), 200)
}

// request builds the HTTP request a channel sends for one message.
func (c Channel) request(ctx context.Context, subject, body string) (*http.Request, error) {
	var payload []byte
	ctype := "application/json"
	switch {
	case c.Kind == model.ChannelNtfy:
		payload, ctype = []byte(truncate(body, 4000)), "text/plain; charset=utf-8"
	case c.Format == model.FormatSlack:
		payload, _ = json.Marshal(map[string]string{"text": truncate("*"+subject+"*\n"+body, 3500)})
	case c.Format == model.FormatTeams:
		payload, _ = json.Marshal(map[string]string{"@type": "MessageCard", "@context": "https://schema.org/extensions",
			"summary": truncate(subject, 200), "title": truncate(subject, 200), "text": truncate(strings.ReplaceAll(body, "\n", "\n\n"), 8000)})
	case c.Format == model.FormatDiscord:
		payload, _ = json.Marshal(map[string]string{"content": truncate("**"+subject+"**\n"+body, 1900)})
	default:
		return nil, fmt.Errorf("unknown channel %s/%s", c.Kind, c.Format)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, errors.New("the channel URL is not valid")
	}
	req.Header.Set("Content-Type", ctype)
	if c.Kind == model.ChannelNtfy {
		req.Header.Set("Title", headerText(subject))
		req.Header.Set("Tags", "remotehound")
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
	}
	return req, nil
}

// send posts one message. Errors name the host and status, never the URL.
func (c Channel) send(ctx context.Context, hc Doer, subject, body string) error {
	req, err := c.request(ctx, subject, body)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		if errors.Is(err, httpx.ErrBlocked) {
			return errors.New(req.URL.Hostname() + " resolves to a private address; channels may only reach public services")
		}
		return fmt.Errorf("%s: %w", req.URL.Hostname(), scrub(err, c))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s answered HTTP %d", req.URL.Hostname(), resp.StatusCode)
	}
	return nil
}

// scrub removes the channel's URL and token from an error text.
func scrub(err error, c Channel) error {
	s := err.Error()
	for _, secret := range []string{c.URL, c.Token} {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[secret]")
		}
	}
	if u, perr := url.Parse(c.URL); perr == nil && len(u.Path) > 1 {
		s = strings.ReplaceAll(s, u.Path, "/[secret]")
	}
	return errors.New(s)
}
