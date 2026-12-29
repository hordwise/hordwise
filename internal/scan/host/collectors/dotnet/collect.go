// Package dotnet reads the .NET Framework's TLS settings from the registry
// (reader.go) and puts them in the report (this file). What
// they mean for the machine's readiness is judged from the report, by
// subject/dotnet.
package dotnet

import (
	"github.com/dernspur/dernspur/internal/data/report/dotnetreport"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/scan/host/collecting"
	"github.com/dernspur/dernspur/internal/scan/host/libfiles"
)

// Collector reads the .NET Framework's settings. It holds nothing.
type Collector struct{}

var _ collecting.Collecting = Collector{}

// Collect reads the .NET Framework's settings. On other systems than
// Windows there is nothing.
func (Collector) Collect(report *machinereport.Report, root string, _ *collecting.Workspace) {
	is64 := report.Machine.Architecture != "386" || libfiles.Uses32BitView()
	d := readSystem(is64)
	if d == nil {
		return
	}
	described := &dotnetreport.Framework{Version: d.Version, Version35: d.Has35, Settings: []dotnetreport.Setting{}}
	for _, s := range d.Settings {
		described.Settings = append(described.Settings, dotnetreport.Setting(s))
	}
	report.DotNet = described
}
