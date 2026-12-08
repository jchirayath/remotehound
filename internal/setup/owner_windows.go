//go:build windows

package setup

// ownedByCaller: setup runs from the Linux image; on Windows the check is not made.
func ownedByCaller(string) error { return nil }
