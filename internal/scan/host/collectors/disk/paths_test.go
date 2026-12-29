package disk

import (
	"reflect"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/diskreport"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
)

func TestPaths(t *testing.T) {
	report := &machinereport.Report{DiskEncryption: &diskreport.Encryption{Volumes: []diskreport.Volume{{Device: "/dev/sda3"}}}}
	if got := (Collector{}).Paths(report); !reflect.DeepEqual(got, []string{"/dev/sda3"}) {
		t.Errorf("paths: %q", got)
	}
	if got := (Collector{}).Paths(&machinereport.Report{}); len(got) != 0 {
		t.Errorf("paths of nothing: %q", got)
	}
}
