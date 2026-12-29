//go:build windows

package dotnet

import "github.com/dernspur/dernspur/internal/scan/host/sysconfig"

// readSystem reads this machine's .NET Framework settings.
func readSystem(is64 bool) *Settings { return Read(sysconfig.SystemRegistry(), is64) }
