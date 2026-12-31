package winhttp

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
)

// Only a WinHTTP setting that keeps TLS 1.3 out is a finding.
func TestStacks(t *testing.T) {
	report := &machinereport.Report{WinHTTP: []windowsreport.WinHTTPSetting{
		{Programs: "64-bit", Protocols: []string{"TLS 1.2"}, AllowsTLS13: false},
		{Programs: "32-bit", Protocols: []string{"TLS 1.2", "TLS 1.3"}, AllowsTLS13: true},
	}}
	parts := Subject{}.Stacks(report)
	if len(parts) != 1 || parts[0].PostQuantum != machinereport.ReadyNo || parts[0].What != "WinHTTP (64-bit programs)" {
		t.Errorf("%+v", parts)
	}
	if len(Subject{}.Stacks(&machinereport.Report{})) != 0 {
		t.Error("nothing set should give nothing")
	}
}

func TestPresent(t *testing.T) {
	if (Subject{}).Present(&machinereport.Report{}) || !(Subject{}).Present(&machinereport.Report{WinHTTP: []windowsreport.WinHTTPSetting{{}}}) {
		t.Error("the section is there when there is a setting, and only then")
	}
}
