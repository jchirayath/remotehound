package deploy

// @feature:devices

import (
	"regexp"
	"strings"
	"testing"
)

// Redirects carry the same secrets in Location (the console's /guacamole
// redirect to RH_GUAC_HOST keeps ?data=, the handoffs carry ?token= and ?c=,
// web-page hops ?r=): the response header is masked with the same pattern.
func TestCaddyLogFilterMasksLocationHeader(t *testing.T) {
	b, err := Bundle.ReadFile("Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\n\s*resp_headers>Location multi_regexp \{\s*regexp "([^"]+)" "\$\{1\}REDACTED"`).FindStringSubmatch(string(b))
	if m == nil {
		t.Fatal("no Location filter in rh_log_filter")
	}
	re := regexp.MustCompile(m[1])
	for _, loc := range []string{
		"https://guac.example.net/guacamole/?data=SECRET&rh_s=ab12",
		"https://guac.example.net/guacamole/?rh_s=ab12&data=SECRET",
		"https://guac.example.net/__remotehound/guacamole?token=SECRET",
		"https://rh.example.com/auth/guacamole?c=SECRET",
		"https://x.rh-services.net/__remotehound/back?r=SECRET",
		"/__remotehound/share?k=SECRET",
	} {
		if out := re.ReplaceAllString(loc, "${1}REDACTED"); strings.Contains(out, "SECRET") {
			t.Errorf("%s logged as %s", loc, out)
		}
	}
	// Every site that logs uses the filter (the optional Guacamole host's
	// commented block too).
	if n, logs := strings.Count(string(b), "import rh_log_filter"), strings.Count(string(b), "output stdout"); n != logs {
		t.Errorf("%d logs, %d of them filtered", logs, n)
	}
}

// Every secret RemoteHound puts in a query string is masked in Caddy's logs:
// the Guacamole blob (data), one-time tokens (token) and public link keys
// (k, ADR-0020 §5).
func TestCaddyLogFilterMasksSecretQueryParameters(t *testing.T) {
	b, err := Bundle.ReadFile("Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`regexp "(\(\[\?&\]\(\?:[^"]+)" "\$\{1\}REDACTED"`).FindStringSubmatch(string(b))
	if m == nil {
		t.Fatal("no query-parameter filter in the Caddyfile")
	}
	re := regexp.MustCompile(m[1])
	for _, uri := range []string{"/guac/?data=SECRET", "/x?a=1&token=SECRET", "/__remotehound/share?k=SECRET", "/__remotehound/open?token=SECRET&x=1", "/api/v1/web/confirm?c=SECRET", "/__remotehound/back?r=SECRET"} {
		if out := re.ReplaceAllString(uri, "${1}REDACTED"); strings.Contains(out, "SECRET") {
			t.Errorf("%s logged as %s", uri, out)
		}
	}
}
