package libraries

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
)

// A copy whose TLS nothing uses takes no part in the TLS answer.
func TestTLSUnused(t *testing.T) {
	report := &machinereport.Report{Libraries: []softwarereport.Library{
		{Name: "Botan", UpstreamVersion: "3.7.1", Path: "/usr/lib/libbotan-3.so.7", TLSUnused: true},
	}}
	if parts := (Finder{}).Stacks(report); len(parts) != 0 {
		t.Errorf("parts: %+v", parts)
	}
}
