package smb

import (
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// Collector reads the settings of Windows' file sharing. It holds nothing.
type Collector struct{}

var _ collecting.Collecting = Collector{}

// Collect puts each side of file sharing that is on in the report. Other systems have none to read.
func (Collector) Collect(report *machinereport.Report, _ string, _ *collecting.Workspace) {
	if report.Machine.OS != "windows" {
		return
	}
	if registry := sysconfig.SystemRegistry(); registry != nil {
		collectWindows(report, registry, sysconfig.WindowsBuild(report.Machine.OSVersion))
	}
}
