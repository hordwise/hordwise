package certificates

import (
	"github.com/hordwise/hordwise/internal/scan/host/npsconf"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// readRADIUS gives the certificates that Windows' RADIUS server uses. A file that cannot be read is
// reported by the part of the scan that reads its policies (collectors/radius).
func readRADIUS() []WindowsBinding {
	registry := sysconfig.SystemRegistry()
	if registry == nil || !npsconf.IsOn(registry) {
		return nil
	}
	path, shown := npsconf.Path()
	policies, err := npsconf.Read(path)
	if err != nil {
		return nil
	}
	return radiusBindings(policies, shown)
}
