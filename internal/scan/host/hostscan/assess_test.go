package hostscan

import (
	"encoding/json"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/cryptopolicyreport"
	"github.com/dernspur/dernspur/internal/data/report/javareport"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/scalar"
	"github.com/dernspur/dernspur/internal/data/report/settingreport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/judge/readiness"
	"github.com/dernspur/dernspur/internal/scan/host/running"
	"github.com/dernspur/dernspur/internal/subject/list"
)

// A saved result holds no readiness answer. Worked out again from the
// record alone, it must be the one the scan gave.
func TestSavedReportGivesTheSameReadiness(t *testing.T) {
	groups := []settingreport.Algorithm{{Name: "x25519", Primitives: []string{"X25519"}}}
	report := &machinereport.Report{
		FIPSMode: scalar.No,
		Libraries: []softwarereport.Library{
			{Name: "OpenSSL", UpstreamVersion: "3.5.9", Path: "/usr/lib64/libcrypto.so.3.5.9", FoundBy: "library folder"},
			{Name: "GnuTLS", UpstreamVersion: "3.8.10", Path: "/usr/lib64/libgnutls.so.30", FoundBy: "library folder",
				LibraryEvidence: softwarereport.LibraryEvidence{LookedFor: []string{"ML-KEM"}, FoundInFile: []string{"ML-KEM"}}},
		},
		CryptoPolicy: &cryptopolicyreport.Policy{Name: "DEFAULT", GnuTLSSet: true, GnuTLSGroups: groups},
		Java:         []javareport.Installation{{Path: "/usr/lib/jvm/java-25-openjdk", Version: "25.0.5.1"}},
	}
	report.Machine.Administrator = scalar.Yes
	report.ContainerFolders = []machinereport.ContainerFolder{{Folder: "/usr/lib/jvm", Is: "an image"}}
	recordUse(report, watchedFiles(report), running.Result{
		Processes: []running.Process{{Program: "/usr/sbin/nginx", Files: []string{"/usr/lib64/libcrypto.so.3.5.9"}, Ports: []int{443},
			Replaced: []string{"/usr/lib64/libssl.so.3", "/usr/lib64/libgnutls.so.30"}}},
	})
	report.ReadinessFacts.Images = []machinereport.ContainerImage{{Name: "image", Layers: []string{"/usr/lib/jvm"}}}
	report.PQReadiness = readiness.Assess(list.All(), report)

	line, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	saved := &machinereport.Report{}
	if err := json.Unmarshal(line, saved); err != nil {
		t.Fatal(err)
	}
	if saved.PQReadiness != nil {
		t.Fatal("the record holds the answer")
	}
	saved.PQReadiness = readiness.Assess(list.All(), saved)
	want, _ := json.Marshal(report.PQReadiness)
	got, _ := json.Marshal(saved.PQReadiness)
	if string(got) != string(want) {
		t.Errorf("readiness read back:\n%s\nat the scan:\n%s", got, want)
	}
	if parts := report.PQReadiness.Parts; parts[0].Use != machinereport.UseListening || len(report.PQReadiness.Images) != 1 {
		t.Errorf("the test should cover use and images: %+v", report.PQReadiness)
	}
}
