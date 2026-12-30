package libraries

import (
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/opensshreport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
)

// What a library is for, and that a copy without TLS says so whatever its name is.
func TestPurpose(t *testing.T) {
	for _, test := range []struct {
		library softwarereport.Library
		want    string
	}{
		{softwarereport.Library{Name: "Nettle"}, "cryptography for GnuTLS and other programs"},
		{softwarereport.Library{Name: "OpenSSL FIPS provider", Description: "Red Hat's"}, "algorithms for OpenSSL's FIPS mode"},
		{softwarereport.Library{Name: "OpenSSL default provider"}, "algorithms for OpenSSL"},
		{softwarereport.Library{Name: "LibreSSL", NoTLS: true, Description: softwarereport.WithoutLibssl}, "cryptography only, as `libssl.dll` is not beside it"},
		{softwarereport.Library{Name: "OpenSSL", Description: softwarereport.InsideNoTLS}, "cryptography only, without TLS"},
		{softwarereport.Library{Name: "Botan", TLSUnused: true}, "cryptography only, as the programs that need it do not use its TLS"},
		{softwarereport.Library{Name: "Other", Description: "part of something"}, "part of something"},
		{softwarereport.Library{Name: "Other"}, "cryptography for other programs"},
	} {
		if got := purpose(test.library); got != test.want {
			t.Errorf("%s: got %q, want %q", test.library.Name, got, test.want)
		}
	}
}

// An SSH program that the SSH section counts by its settings file is not a library "not
// used for SSH", under any of its names. Another SSH program is left to the report, which
// drops those that have a row.
func TestOtherLibrariesWithoutCountedSSH(t *testing.T) {
	report := &machinereport.Report{
		SSHClients: []opensshreport.Client{{Program: `C:\Windows\System32\OpenSSH\ssh.exe`}},
		Libraries: []softwarereport.Library{
			{Name: "OpenSSH", Path: `C:\Windows\System32\OpenSSH\ssh.exe`, Description: softwarereport.InsideSSHClient},
			{Name: "OpenSSH", Path: `C:\other.exe`, OtherPaths: []string{`C:\windows\system32\openssh\ssh.exe`}, Description: softwarereport.InsideSSHClient},
			{Name: "PuTTY", Path: `C:\putty.exe`, Description: softwarereport.InsideSSHClient},
			{Name: "Nettle", Path: `C:\nettle.dll`, OtherPaths: []string{`C:\n.dll`}}}}
	others := Finder{}.otherLibraries(report)
	if len(others) != 2 || others[0].Where != `C:\putty.exe` || len(others[1].OtherPaths) != 1 {
		t.Errorf("got %+v", others)
	}
}

// The FIPS provider has the algorithms of its version, whatever the policy says of it.
func TestFIPSProviderAlgorithms(t *testing.T) {
	for version, want := range map[string]struct {
		algorithms string
		none       bool
	}{"3.5.10": {"ML-KEM ML-DSA SLH-DSA", false}, "3.0.7": {"", true}, "": {"", false}} {
		report := &machinereport.Report{Libraries: []softwarereport.Library{{Name: fipsProviderName, UpstreamVersion: version, Path: "/fips.so"}}}
		got := Finder{}.otherLibraries(report)[0]
		if strings.Join(got.Algorithms, " ") != want.algorithms || got.NoAlgorithms != want.none {
			t.Errorf("%q: %q, none %v", version, got.Algorithms, got.NoAlgorithms)
		}
	}
}
