package encryptionkeys

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestPathsAsFound: a path from a program's settings becomes the one that the search of the disk
// gives for the same file. Windows' own forms are only known as full paths there.
func TestPathsAsFound(t *testing.T) {
	type sample struct{ root, path, want string }
	samples := []sample{
		{"", "keys/a.pem", "keys/a.pem"}, // not a full path
		{"", "", ""},
	}
	if runtime.GOOS == "windows" {
		folder, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		drive := filepath.VolumeName(folder)
		samples = append(samples,
			sample{"", "C:/keys//a.pem", `C:\keys\a.pem`},
			sample{"", "/keys//b/../a.pem", drive + `\keys\a.pem`},
			sample{`C:\root`, "/keys//b/../a.pem", "/keys/a.pem"},
		)
	} else {
		samples = append(samples,
			sample{"", "/keys//b/../a.pem", "/keys/a.pem"},
			sample{"/root", "/keys//b/../a.pem", "/keys/a.pem"},
			sample{"", "C:/keys//a.pem", "C:/keys//a.pem"},
		)
	}
	for _, s := range samples {
		if got := (&programKeys{root: s.root}).asFound(s.path); got != s.want {
			t.Errorf("under %q, %q is %q, want %q", s.root, s.path, got, s.want)
		}
	}
}
