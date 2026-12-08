//go:build linux

package main

import (
	"syscall"
	"unsafe"
)

// hideInput turns echo off on stdin for a typed secret. The image is
// distroless (no stty), so it sets the terminal mode itself.
func hideInput() (func(), error) {
	var t syscall.Termios
	fd := uintptr(syscall.Stdin)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&t))); e != 0 { // #nosec G103 -- termios ioctl
		return nil, e
	}
	old := t
	t.Lflag &^= syscall.ECHO
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&t))); e != 0 { // #nosec G103 -- termios ioctl
		return nil, e
	}
	return func() {
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&old))) // #nosec G103 -- termios ioctl
	}, nil
}
