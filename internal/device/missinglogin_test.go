package device

// @feature:devices

import (
	"strings"
	"testing"
)

// The Screen Sharing hint names the settings app the Mac actually has:
// System Preferences before macOS 13 (e.g. OS X 10.9), System Settings after.
func TestMacLoginHintNamesTheRightSettingsApp(t *testing.T) {
	for ver, want := range map[string]string{
		"10.9.5": "System Preferences → Sharing → Screen Sharing",
		"12.7":   "System Preferences → Sharing → Screen Sharing",
		"13.0":   "System Settings → General → Sharing → Screen Sharing",
		"26.6.2": "System Settings → General → Sharing → Screen Sharing",
		"":       "System Settings → General → Sharing → Screen Sharing",
		"x.y":    "System Settings → General → Sharing → Screen Sharing",
	} {
		if got := missingLogin("vnc", "macos", ver, map[string]string{}); !strings.Contains(got, want) {
			t.Errorf("%q: %s", ver, got)
		}
	}
	if got := missingLogin("vnc", "macos", "10.9.5", map[string]string{"username": "ada", "password": "x"}); got != "" {
		t.Errorf("hint shown with a saved login: %s", got)
	}
}
