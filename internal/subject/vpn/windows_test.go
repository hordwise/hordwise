package vpn

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/vpnreport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
)

// TestWindowsServerAnswers: every type that is on has an answer. SSTP's is that of Windows' own TLS.
func TestWindowsServerAnswers(t *testing.T) {
	schannel := func(answer string) []machinereport.PQPart {
		return []machinereport.PQPart{{Protocol: machinereport.AnswerTLS, Name: "OpenSSL", PostQuantum: machinereport.ReadyNo},
			{Protocol: machinereport.AnswerTLS, Name: windowsreport.NameSChannel, PostQuantum: answer}}
	}
	custom := &vpnreport.WindowsIPsecPolicy{KeyEstablishment: ikereport.DescribeKeyEstablishment(20)}
	for _, c := range []struct {
		name  string
		vpn   vpnreport.WindowsVPNType
		parts []machinereport.PQPart
		want  string
		why   string
	}{
		{"IKEv2", vpnreport.WindowsVPNType{Name: "IKEv2", Enabled: true}, nil, machinereport.ReadyNo, "default policy"},
		{"IKEv2, custom", vpnreport.WindowsVPNType{Name: "IKEv2", Enabled: true, CustomPolicy: custom}, nil, machinereport.ReadyNo, "custom policy"},
		{"L2TP", vpnreport.WindowsVPNType{Name: "L2TP", Enabled: true}, nil, machinereport.ReadyNo, "IKEv1"},
		{"PPTP", vpnreport.WindowsVPNType{Name: "PPTP", Enabled: true}, nil, machinereport.ReadyNo, "PPTP"},
		{"SSTP, ready", vpnreport.WindowsVPNType{Name: "SSTP", Enabled: true}, schannel(machinereport.ReadyYes), machinereport.ReadyYes, "has ML-KEM"},
		{"SSTP, not ready", vpnreport.WindowsVPNType{Name: "SSTP", Enabled: true}, schannel(machinereport.ReadyNo), machinereport.ReadyNo, "not ready"},
		{"SSTP, not known", vpnreport.WindowsVPNType{Name: "SSTP", Enabled: true}, nil, machinereport.ReadyUnknown, "not known"},
		{"SSTP behind a proxy", vpnreport.WindowsVPNType{Name: "SSTP", Enabled: true, TLSElsewhere: true}, schannel(machinereport.ReadyYes), machinereport.ReadyUnknown, "another machine"},
	} {
		report := &machinereport.Report{VPN: &vpnreport.Settings{WindowsServer: &vpnreport.WindowsServer{Types: []vpnreport.WindowsVPNType{c.vpn, {Name: "off"}}}}}
		parts := Subject{}.Conclude(report, c.parts)
		if len(parts) != 1 || parts[0].PostQuantum != c.want || !strings.Contains(parts[0].Why, c.why) || parts[0].Protocol != machinereport.AnswerVPN {
			t.Errorf("%s: %+v", c.name, parts)
		}
	}
	if parts := (Subject{}).Conclude(&machinereport.Report{}, nil); len(parts) != 0 {
		t.Errorf("no VPN: %+v", parts)
	}
}
