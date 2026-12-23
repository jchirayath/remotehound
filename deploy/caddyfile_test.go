package deploy

// @feature:devices

import (
	"regexp"
	"strings"
	"testing"
)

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
