package api

// @feature:sessions

import "testing"

// A file moved through a remote session is logged without its name.
func TestLogPathDropsStreamFileNames(t *testing.T) {
	for in, want := range map[string]string{
		"/guacamole/api/session/tunnels/abc/streams/3/payroll-2026.xlsx": "/guacamole/api/session/tunnels/abc/streams/3/…",
		"/guacamole/api/session/tunnels/abc/streams/3/a/b":               "/guacamole/api/session/tunnels/abc/streams/3/…",
		"/guacamole/api/session/tunnels/abc/streams/3":                   "/guacamole/api/session/tunnels/abc/streams/3",
		"/guacamole/api/session/tunnels/abc/protocol":                    "/guacamole/api/session/tunnels/abc/protocol",
		"/api/v1/devices":       "/api/v1/devices",
		"/guacamole/api/tokens": "/guacamole/api/tokens",
	} {
		if got := logPath(in); got != want {
			t.Errorf("logPath(%q) = %q, want %q", in, got, want)
		}
	}
}
