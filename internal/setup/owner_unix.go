//go:build !windows

package setup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// ownedByCaller refuses a path (when it exists) that another user owns or that
// is group- or world-writable.
func ownedByCaller(p string) error {
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s belongs to another user (uid %d, you are %d): use a directory of your own (with docker run, add --user \"$(id -u):$(id -g)\")", p, st.Uid, os.Getuid())
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by other users (mode %v): chmod go-w it, or use a directory of your own", p, fi.Mode().Perm())
	}
	return nil
}
