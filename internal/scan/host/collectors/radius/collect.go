// Package radius reads the policies of Windows' RADIUS server into the report, for the subject of the
// same name. Package npsconf reads the file.
package radius

import (
	"errors"
	"io/fs"
	"slices"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/radiusreport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/npsconf"
	"github.com/hordwise/hordwise/internal/scan/host/problem"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// Collector reads the policies. It holds nothing.
type Collector struct{}

var _ collecting.Collecting = Collector{}

// Collect puts the server in the report if this is Windows, and it has one that is on.
func (Collector) Collect(report *machinereport.Report, _ string, _ *collecting.Workspace) {
	if report.Machine.OS != "windows" {
		return
	}
	registry := sysconfig.SystemRegistry()
	if registry == nil || !npsconf.IsOn(registry) {
		return
	}
	path, shown := npsconf.Path()
	collect(report, path, shown)
}

func collect(report *machinereport.Report, path, shown string) {
	policies, err := npsconf.Read(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		report.FilesNotRead = append(report.FilesNotRead, problem.File(shown, err))
		return
	}
	server := &radiusreport.Server{File: shown, Policies: []radiusreport.Policy{}}
	for _, policy := range policies {
		server.Policies = append(server.Policies, radiusreport.Policy{Name: policy.Name, Allows: policy.Allows,
			Methods: methods(policy), Certificates: append([]string{}, policy.Certificates...)})
	}
	report.RADIUS = server
}

// methods names the ways of logging in, each once. Those of EAP count only if EAP is allowed.
func methods(policy npsconf.Policy) []settingreport.Algorithm {
	found := []settingreport.Algorithm{}
	add := func(method settingreport.Algorithm) {
		if !slices.ContainsFunc(found, func(m settingreport.Algorithm) bool { return m.Name == method.Name }) {
			found = append(found, method)
		}
	}
	if slices.Contains(policy.Methods, radiusreport.EAP) {
		for _, number := range policy.EAP {
			add(radiusreport.EAPMethod(number))
		}
	}
	for _, number := range policy.Methods {
		if number != radiusreport.EAP {
			add(radiusreport.Method(number))
		}
	}
	return found
}
