package httpx

// SecretURLs (webhook and ntfy URLs are credentials): no redirect is
// followed, and a transport error carries the host, not the URL.
//
// @feature:notifications

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecretURLsFollowNoRedirectAndHideTheURL(t *testing.T) {
	followed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed = true
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c := New(Options{AllowPrivate: []string{"127.0.0.1"}, SecretURLs: true})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/hook/s3cret", strings.NewReader("{}"))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if followed || resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("redirect followed (%v) or status %d", followed, resp.StatusCode)
	}

	// A transport error names the host only.
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	addr := dead.URL
	dead.Close()
	req, _ = http.NewRequestWithContext(context.Background(), http.MethodPost, addr+"/hook/s3cret", strings.NewReader("{}"))
	if _, err := c.Do(req); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("err = %v", err)
	}
}
