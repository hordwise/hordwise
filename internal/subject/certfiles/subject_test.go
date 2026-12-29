package certfiles

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/certreport"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
)

// TestPresent has a machine with only one of the things the section shows: each
// alone is enough for it to appear.
func TestPresent(t *testing.T) {
	if (Subject{}).Present(&machinereport.Report{}) {
		t.Error("nothing: present")
	}
	for name, report := range map[string]*machinereport.Report{
		"certificate files":     {CertificateFiles: []certreport.CertificateFile{{}}},
		"files left out":        {FilesLeftOut: []certreport.FilesLeftOut{{}}},
		"key files":             {KeyFiles: []certreport.KeyFile{{}}},
		"store certificates":    {StoreCertificates: []certreport.CertificateFile{{}}},
		"certificates left out": {StoreCertificatesLeftOut: []certreport.StoreLeftOut{{}}},
	} {
		if !(Subject{}).Present(report) {
			t.Errorf("only %s: not present", name)
		}
	}
}
