package radius

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/npsconf"
	"github.com/hordwise/hordwise/internal/scan/host/problem"
)

// Each method is listed once, and those of EAP only if the policy allows EAP.
func TestMethods(t *testing.T) {
	t.Parallel()
	for want, policy := range map[string]npsconf.Policy{
		"PEAP; EAP-MS-CHAP v2; EAP type 99; MS-CHAP v2; ": {Methods: []int{4, 5, 10}, EAP: []int{25, 26, 99}},
		"PAP; No login; Login type 42; ":                  {Methods: []int{1, 7, 42}, EAP: []int{25}},
		"":                                                {Methods: []int{5}},
	} {
		got := ""
		for _, method := range methods(policy) {
			got += method.Name + "; "
		}
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestCollect(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	report := &machinereport.Report{}
	if collect(report, filepath.Join(folder, "none.xml"), "none"); report.RADIUS != nil || len(report.FilesNotRead) != 0 {
		t.Errorf("no file: %+v", report)
	}
	broken := filepath.Join(folder, "broken.xml")
	if err := os.WriteFile(broken, []byte("<Root><Children>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if collect(report, broken, "ias.xml"); report.RADIUS != nil || len(report.FilesNotRead) != 1 || report.FilesNotRead[0].Path != "ias.xml" {
		t.Errorf("a broken file: %+v", report)
	}
	problem.AddFiles(report)
	if len(report.Problems) != 1 {
		t.Errorf("problems: %q", report.Problems)
	}
	empty := filepath.Join(folder, "empty.xml")
	if err := os.WriteFile(empty, []byte("<Root/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if collect(report, empty, "ias.xml"); report.RADIUS == nil || len(report.RADIUS.Policies) != 0 {
		t.Errorf("no policies: %+v", report.RADIUS)
	}
}
