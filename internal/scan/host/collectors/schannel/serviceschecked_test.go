package schannel

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// TestServicesChecked: the note says to scan the services over the network only if this
// scan has not shown what they accept.
func TestServicesChecked(t *testing.T) {
	answered := servicereport.Service{}
	answered.TLS = new(tlsreport.Report)
	for name, c := range map[string]struct {
		check *servicereport.Check
		want  string
	}{
		"not connected to": {nil, settingsNote + scanNote},
		"none answered":    {&servicereport.Check{Services: []servicereport.Service{{}}}, settingsNote + scanNote},
		"one answered":     {&servicereport.Check{Services: []servicereport.Service{{}, answered}}, settingsNote + servicesNote},
	} {
		report := &machinereport.Report{Notes: []string{"another note", settingsNote + scanNote}, ServiceCheck: c.check}
		ServicesChecked(report)
		if report.Notes[0] != "another note" || report.Notes[1] != c.want {
			t.Errorf("%s: %q", name, report.Notes)
		}
	}
}
