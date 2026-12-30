package softwarereport

import "testing"

// Paths from Windows and from elsewhere are taken apart alike, on any system.
func TestPathsOfAnySystem(t *testing.T) {
	for path, want := range map[string]string{
		`C:\Program Files\Git\openssl.exe`: "openssl.exe", "/usr/bin/openssl": "openssl", "openssl": "openssl", `C:/Git\bin/a.dll`: "a.dll", "": "",
	} {
		if got := FileName(path); got != want {
			t.Errorf("FileName(%q) is %q, want %q", path, got, want)
		}
	}
	for _, c := range []struct {
		file, folder string
		want         bool
	}{
		{`C:\ssl\modules\fips.dll`, `C:\ssl\modules`, true},
		{`C:\ssl\modules\fips.dll`, `C:/ssl/modules/`, true},
		{`C:\ssl\modules\fips.dll`, `C:\ssl`, false},
		{"/usr/lib64/ossl-modules/fips.so", "/usr/lib64/ossl-modules", true},
		{"/usr/lib64/other/fips.so", "/usr/lib64/ossl-modules", false},
	} {
		if got := InFolder(c.file, c.folder); got != c.want {
			t.Errorf("InFolder(%q, %q) is %v", c.file, c.folder, got)
		}
	}
}
