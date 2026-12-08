package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jchirayath/remotehound/internal/core/httpx"
)

// Client is RemoteHound's side of the helper API. A nil *Client means the
// firewall is not configured.
type Client struct {
	base  *url.URL
	token []byte
	http  *httpx.Client
	slow  *httpx.Client // PUT /v1/policy and /v1/geo: a rebuild with large sets takes seconds
}

// NewClient builds a client for base (e.g. http://172.29.0.1:9092). The SSRF
// guard is opened for that one host only.
func NewClient(base *url.URL, token []byte) *Client {
	return &Client{base: base, token: token,
		http: httpx.New(httpx.Options{Timeout: 25 * time.Second, Retries: 1, AllowPrivate: []string{base.Hostname()}}),
		slow: httpx.New(httpx.Options{Timeout: 90 * time.Second, AllowPrivate: []string{base.Hostname()}})}
}

// Configured reports whether a helper URL is set.
func (c *Client) Configured() bool { return c != nil && c.base != nil }

// Address is the helper's host:port, for display.
func (c *Client) Address() string {
	if !c.Configured() {
		return ""
	}
	return c.base.Host
}

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	return c.callWith(ctx, c.http, method, path, in, out)
}

func (c *Client) callWith(ctx context.Context, hc *httpx.Client, method, path string, in, out any) error {
	if !c.Configured() {
		return fmt.Errorf("rh-firewall is not configured (RH_FIREWALL_URL is empty)")
	}
	u := *c.base
	u.Path, u.RawQuery, _ = strings.Cut(path, "?")
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+string(c.token))
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("rh-firewall unreachable at %s: %w", c.base.Host, err)
	}
	defer resp.Body.Close()
	rd := io.LimitReader(resp.Body, 8<<20)
	if resp.StatusCode >= 300 {
		re := &RemoteError{Status: resp.StatusCode}
		if json.NewDecoder(rd).Decode(re) != nil || re.Code == "" {
			re.Code, re.Detail = "http_"+strconv.Itoa(resp.StatusCode), "unexpected answer from rh-firewall"
		}
		return re
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(rd).Decode(out)
}

// Status returns the helper's live view.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var st Status
	err := c.call(ctx, http.MethodGet, "/v1/status", nil, &st)
	return st, err
}

// Knocks returns datagrams recorded after seq.
func (c *Client) Knocks(ctx context.Context, after int64) (KnocksPage, error) {
	var p KnocksPage
	err := c.call(ctx, http.MethodGet, "/v1/knocks?after="+strconv.FormatInt(after, 10), nil, &p)
	return p, err
}

// Push replaces the helper's address sets.
func (c *Client) Push(ctx context.Context, d DesiredState) (ApplyResult, error) {
	var res ApplyResult
	err := c.call(ctx, http.MethodPut, "/v1/state", d, &res)
	return res, err
}

// PushPolicy replaces the helper's policy (ADR-0014).
func (c *Client) PushPolicy(ctx context.Context, p Policy) (PolicyStatus, error) {
	var res PolicyStatus
	err := c.callWith(ctx, c.slow, http.MethodPut, "/v1/policy", p, &res)
	return res, err
}

// PushGeo replaces the helper's country sets (ADR-0014).
func (c *Client) PushGeo(ctx context.Context, g GeoSet) (GeoStatus, error) {
	var res GeoStatus
	err := c.callWith(ctx, c.slow, http.MethodPut, "/v1/geo", g, &res)
	return res, err
}
