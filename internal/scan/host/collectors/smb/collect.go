package smb

import (
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// Collector reads the settings of Windows' file sharing, and of Samba. It holds nothing.
type Collector struct{}

var _ collecting.Collecting = Collector{}

// Collect puts each side of Windows' file sharing that is on in the report, or Samba's server. The
// file sharing of macOS has no settings like these.
func (Collector) Collect(report *machinereport.Report, root string, _ *collecting.Workspace) {
	switch report.Machine.OS {
	case "windows":
		if registry := sysconfig.SystemRegistry(); registry != nil {
			collectWindows(report, registry, sysconfig.WindowsBuild(report.Machine.OSVersion))
		}
	case "linux", "freebsd":
		collectSamba(report, root)
	}
}
