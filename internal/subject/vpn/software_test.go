package vpn

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/goreport"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/scalar"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/data/report/vpnreport"
)

// TestSoftwareParts checks each version rule: strongSwan has ML-KEM from
// 6.0, Libreswan from 5.4 (safely from 5.4.2), and not in FIPS mode.
func TestSoftwareParts(t *testing.T) {
	tests := []struct {
		name, version, answer string
		fips                  bool
	}{
		{"strongSwan", "5.9.14", machinereport.ReadyNo, false},
		{"strongSwan", "6.0.0", machinereport.ReadyYes, false},
		{"strongSwan", "6.0.6", machinereport.ReadyYes, true}, // strongSwan accepts ML-KEM in FIPS mode
		{"strongSwan", "", machinereport.ReadyUnknown, false},
		{"Libreswan", "4.12", machinereport.ReadyNo, false},
		{"Libreswan", "5.4.1", machinereport.ReadyNo, false},
		{"Libreswan", "5.4.2", machinereport.ReadyYes, false},
		{"Libreswan", "5.4.2", machinereport.ReadyNo, true}, // FIPS mode rules it out
		{"Libreswan", "", machinereport.ReadyUnknown, false},
		{"Tailscale", "1.104.2", machinereport.ReadyNo, false},
		{"Tailscale", "1.106.6", machinereport.ReadyYes, false},
		{"Tailscale", "", machinereport.ReadyUnknown, false},
		{"NetBird", "0.84.1", machinereport.ReadyNo, false},
		{"NetBird", "0.85.2", machinereport.ReadyUnknown, false}, // off unless switched on
	}
	for _, test := range tests {
		mode := scalar.No
		if test.fips {
			mode = scalar.Yes
		}
		report := &machinereport.Report{FIPSMode: mode, VPNSoftware: []vpnreport.Program{{Name: test.name, Version: test.version, Program: "/usr/lib/ipsec/x"}}}
		parts := softwareParts(report)
		if len(parts) != 1 {
			t.Fatalf("%s %s: %d parts", test.name, test.version, len(parts))
		}
		part := parts[0]
		if part.Protocol != machinereport.AnswerVPN || part.PostQuantum != test.answer || part.File != "/usr/lib/ipsec/x" {
			t.Errorf("%s %s (FIPS %v): %+v, want %s", test.name, test.version, test.fips, part, test.answer)
		}
	}
}

// NetBird's ML-KEM has a switch, which counts only in a version that has ML-KEM.
func TestNetBirdSwitch(t *testing.T) {
	for _, test := range []struct{ version, setting, answer string }{
		{"0.85.2", vpnreport.On, machinereport.ReadyYes},
		{"0.85.2", vpnreport.Off, machinereport.ReadyNo},
		{"0.85.2", "", machinereport.ReadyUnknown},
		{"0.84.1", vpnreport.On, machinereport.ReadyNo},
	} {
		parts := softwareParts(&machinereport.Report{VPNSoftware: []vpnreport.Program{{Name: "NetBird", Version: test.version, MLKEMSetting: test.setting}}})
		if len(parts) != 1 || parts[0].PostQuantum != test.answer {
			t.Errorf("%+v: got %+v", test, parts)
		}
	}
}

// A package that brought a Go program is listed with that program only.
func TestPackageVersionOfGoProgram(t *testing.T) {
	report := &machinereport.Report{Packages: []softwarereport.Package{{Name: "openssl", Version: "3.5"}},
		GoPrograms: []goreport.Program{{Path: "/usr/bin/other"}, {Path: "/usr/bin/netbird", Package: &softwarereport.Package{Name: "netbird", Version: "0.85.2-1"}}}}
	if version, found := PackageVersion(report, "netbird"); version != "0.85.2" || !found {
		t.Errorf("got %q, %v", version, found)
	}
	if _, found := PackageVersion(report, "tailscale"); found {
		t.Error("found a package that is not there")
	}
}
