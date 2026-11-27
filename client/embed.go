// Package client embeds the device bootstrap scripts so the server binary is
// self-contained. The scripts are templates with two placeholders,
// __RH_BASE_URL__ and __RH_CODE__, replaced by internal/enroll; bootstrap.sh
// also has the __RH_ADOPT_*__ set, filled only for the install script a typed
// device fetches over SSH (enroll.InstallScript).
package client

import _ "embed"

// BootstrapSH is the POSIX sh bootstrap for Linux and macOS.
//
//go:embed bootstrap.sh
var BootstrapSH string

// BootstrapPS1 is the PowerShell bootstrap for Windows.
//
//go:embed bootstrap.ps1
var BootstrapPS1 string
