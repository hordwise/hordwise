//go:build windows

package dotnet

import "github.com/hordwise/hordwise/internal/scan/host/sysconfig"

// readSystem reads this machine's .NET Framework settings.
func readSystem(is64 bool) *Settings { return Read(sysconfig.SystemRegistry(), is64) }
