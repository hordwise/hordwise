package machinecerts

import (
	"slices"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/certreport"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
)

// The file of an expired certificate is looked up too, though it has no part in the answer.
func TestPaths(t *testing.T) {
	report := &machinereport.Report{Certificates: []certreport.MachineCertificate{{Store: "/a", Expired: true}, {Store: "/b"}}}
	if got := (Collector{}).Paths(report); !slices.Equal(got, []string{"/a", "/b"}) {
		t.Errorf("paths: %q", got)
	}
}
