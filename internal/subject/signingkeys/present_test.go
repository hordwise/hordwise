package signingkeys

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/signingreport"
)

// TestPresent has a machine with only one of the things the section shows: each
// alone is enough for it to appear.
func TestPresent(t *testing.T) {
	if (Subject{}).Present(&machinereport.Report{}) {
		t.Error("nothing: present")
	}
	for name, report := range map[string]*machinereport.Report{
		"signing keys":          {SigningKeys: []signingreport.Key{{}}},
		"unsigned repositories": {UnsignedRepositories: []string{"local"}},
		"image signing":         {ImageSigning: &signingreport.ImageSigning{}},
		"Secure Boot":           {SecureBoot: &signingreport.SecureBoot{}},
		"kernel keys":           {KernelKeys: &signingreport.KernelKeys{}},
	} {
		if !(Subject{}).Present(report) {
			t.Errorf("only %s: not present", name)
		}
	}
}
