//go:build !linux

package main

import (
	"os"
	"os/exec"
)

// hideInput turns echo off on stdin for a typed secret (stty on non-Linux
// systems, where setup runs from source rather than from the image).
func hideInput() (func(), error) {
	stty := func(arg string) error {
		c := exec.Command("stty", arg) // #nosec G204 -- "echo" or "-echo"
		c.Stdin = os.Stdin
		return c.Run()
	}
	if err := stty("-echo"); err != nil {
		return nil, err
	}
	return func() { _ = stty("echo") }, nil
}
