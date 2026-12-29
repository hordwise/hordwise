package readiness

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/scalar"
	"github.com/dernspur/dernspur/internal/data/report/vpnreport"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/subject/list"
)

// TestReadinessVPNSoftware: the VPN answer is made of the software found
// and the connections' settings together, and software with no settings
// still gives an answer.
func TestReadinessVPNSoftware(t *testing.T) {
	old := vpnreport.Program{Name: "strongSwan", Version: "5.9.13", Program: "/usr/lib/ipsec/charon"}
	current := vpnreport.Program{Name: "Libreswan", Version: "5.4.2", Program: "/usr/libexec/ipsec/pluto"}
	ready := vpnreport.IPsecConnection{Software: "Libreswan", Name: "pq", File: "/etc/ipsec.conf",
		IKEVersion: "IKEv2", Proposals: "aes_gcm256-sha2_256-dh19;addke1=ml_kem_768"}

	tests := []struct {
		name     string
		software []vpnreport.Program
		vpn      *vpnreport.Settings
		want     string
	}{
		{"nothing found", nil, nil, ""},
		{"old software, no settings", []vpnreport.Program{old}, nil, machinereport.ReadyNo},
		{"current software, no settings", []vpnreport.Program{current}, nil, machinereport.ReadyYes},
		{"current software and a ready connection", []vpnreport.Program{current},
			&vpnreport.Settings{IPsec: []vpnreport.IPsecConnection{ready}}, machinereport.ReadyYes},
		{"old software beside current", []vpnreport.Program{old, current}, nil, machinereport.ReadyPartly},
		{"a ready connection, software not known", nil,
			&vpnreport.Settings{IPsec: []vpnreport.IPsecConnection{ready}}, machinereport.ReadyYes},
	}
	for _, test := range tests {
		report := &machinereport.Report{FIPSMode: scalar.No, VPNSoftware: test.software, VPN: test.vpn}
		if got := Assess(list.All(), report).Answer(machinereport.AnswerVPN); got != test.want {
			t.Errorf("%s: VPN %q, want %q", test.name, got, test.want)
		}
	}
}

// TestReadinessVPNSoftwareInUse: when every running program was seen, an
// old copy that nothing runs does not spoil a machine whose running VPN
// software is ready, as for a library.
func TestReadinessVPNSoftwareInUse(t *testing.T) {
	report := &machinereport.Report{FIPSMode: scalar.No, VPNSoftware: []vpnreport.Program{
		{Name: "strongSwan", Version: "5.9.13", Program: "/usr/lib/ipsec/charon"},
		{Name: "Libreswan", Version: "5.4.2", Program: "/usr/libexec/ipsec/pluto"},
	}}
	parts := stacks(vpnSubject(t), report)
	parts[0].Use, parts[1].Use = machinereport.UseNotSeen, machinereport.UseRunning
	if got := Overall(reportParts(parts), machinereport.AnswerVPN, true); got != machinereport.ReadyYes {
		t.Errorf("complete: %s", got)
	}
	if got := Overall(reportParts(parts), machinereport.AnswerVPN, false); got != machinereport.ReadyPartly {
		t.Errorf("incomplete: %s", got)
	}
}

// vpnSubject finds the VPN subject in the list of host subjects.
func vpnSubject(t *testing.T) subject.Host {
	t.Helper()
	for _, s := range list.All().Hosts {
		if s.Name() == "vpn" {
			return s
		}
	}
	t.Fatal("no vpn subject")
	return nil
}
