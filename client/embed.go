// Package client embeds the device bootstrap scripts so the server binary is
// self-contained. The scripts are templates with two placeholders,
// __RH_BASE_URL__ and __RH_CODE__, replaced by internal/enroll; bootstrap.sh
// also has the __RH_ADOPT_*__ set, filled only for the install script a typed
// device fetches over SSH (enroll.InstallScript).
package client

import "embed"

// BootstrapSH is the POSIX sh bootstrap for Linux and macOS.
//
//go:embed bootstrap.sh
var BootstrapSH string

// UpdateUnpackSH is the first part of a client.update script: it unpacks and
// runs what follows it, bootstrap.sh compressed (enroll.UpdateScript).
//
//go:embed update-unpack.sh
var UpdateUnpackSH string

// Signed is the project's signing keys and its newest signed client version
// (ADR-0013); internal/clientupdate reads it.
//
//go:embed signed
var Signed embed.FS

// BootstrapPS1 is the PowerShell bootstrap for Windows.
//
//go:embed bootstrap.ps1
var BootstrapPS1 string
