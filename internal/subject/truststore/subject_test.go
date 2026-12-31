package truststore

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/trustreport"
)

// TestPresent has a machine with only one of the things the section shows: each
// alone is enough for it to appear.
func TestPresent(t *testing.T) {
	if (Subject{}).Present(&machinereport.Report{}) {
		t.Error("nothing: present")
	}
	for name, report := range map[string]*machinereport.Report{
		"trust stores": {TrustStores: []trustreport.Store{{}}},
		"refused CAs":  {RefusedCAs: []trustreport.RefusedCAs{{}}},
	} {
		if !(Subject{}).Present(report) {
			t.Errorf("only %s: not present", name)
		}
	}
}
