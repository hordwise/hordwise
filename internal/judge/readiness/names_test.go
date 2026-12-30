package readiness

import (
	"slices"
	"testing"
)

// TestNamesOfWindowsPrograms: a report of a Windows machine names its programs without their
// folders, on whichever system it is read.
func TestNamesOfWindowsPrograms(t *testing.T) {
	got := namesOf([]string{`C:\Program Files\Git\openssl.exe`, `C:\Git\libcurl.dll`, "/usr/bin/curl"})
	if want := []string{"curl", "libcurl.dll", "openssl.exe"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
