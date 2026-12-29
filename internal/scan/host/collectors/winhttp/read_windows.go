//go:build windows

package winhttp

import "github.com/dernspur/dernspur/internal/scan/host/sysconfig"

// readSystem reads this machine's WinHTTP protocol settings.
func readSystem(is64 bool) []Setting { return Read(sysconfig.SystemRegistry(), is64) }
