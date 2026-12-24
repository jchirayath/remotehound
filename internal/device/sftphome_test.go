package device

// @feature:devices

import "testing"

// Regression: with no sftp-directory, guacd uploads a file dropped on an SSH
// session to "/", which a normal login cannot write, so every drag-and-drop
// failed (found on betty, 2026-12-23). The drop folder is the login's home
// when the device's OS says where that is, and nothing (guacd's default)
// otherwise.
func TestSFTPHome(t *testing.T) {
	cases := []struct{ os, user, want string }{
		{"macos", "jacobc", "/Users/jacobc"},
		{"linux", "ada", "/home/ada"},
		{"linux", "root", "/root"},
		{"macos", "root", "/var/root"},
		{"linux", "first.last-2_x", "/home/first.last-2_x"},
		{"windows", "ada", ""}, // Windows OpenSSH paths are /C:/Users/…: not guessed
		{"", "ada", ""},        // another machine (an extra service's target)
		{"linux", "", ""},      // asked at connect
		{"linux", "../etc", ""},
		{"linux", "a/b", ""},
		{"linux", ".", ""},
		{"linux", "..", ""},
		{"linux", "ada smith", ""},
		{"linux", `CORP\ada`, ""},
		{"linux", "-ada", ""},
	}
	for _, c := range cases {
		if got := sftpHome(c.os, c.user); got != c.want {
			t.Errorf("sftpHome(%q, %q) = %q, want %q", c.os, c.user, got, c.want)
		}
	}
}
