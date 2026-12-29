package vpn_test

// Tests of the VPN settings as a subject, in an outside test package
// because they use the policy, which uses the list of subjects, which
// holds this subject.

import (
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/ikereport"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/settingreport"
	"github.com/dernspur/dernspur/internal/data/report/vpnreport"
	"github.com/dernspur/dernspur/internal/judge/policy"
	"github.com/dernspur/dernspur/internal/subject/list"
	"github.com/dernspur/dernspur/internal/subject/vpn"
)

// TestJudgeKeyEstablishmentMethods checks that the key exchanges of an IPsec
// connection and a WireGuard tunnel are judged, with the names the policy
// uses for the protocol and the use (the vpn package spells them out, since
// it cannot import the policy).
func TestJudgeKeyEstablishmentMethods(t *testing.T) {
	report := &machinereport.Report{VPN: &vpnreport.Settings{
		IPsec: []vpnreport.IPsecConnection{{
			Software: "strongSwan", Name: "office", ProposalsSetIn: "/etc/swanctl/swanctl.conf",
			KeyEstablishment: []ikereport.AlgorithmReport{ikereport.DescribeKeyEstablishment(14)}, // MODP-2048
		}},
		WireGuard: []vpnreport.WireGuardTunnel{{
			Name: "wg0", File: "/etc/wireguard/wg0.conf", Peers: 1,
			KeyEstablishment: []settingreport.Algorithm{{Name: "X25519", Primitives: []string{"X25519"}}},
		}},
	}}
	verdicts := policy.Default(list.All()).JudgeHost(report)

	if got := verdicts.Of(vpnreport.PartVPNKex, "MODP-2048").Classification; got == "" {
		t.Errorf("the IPsec key establishment was not judged")
	}
	if got := verdicts.Of(vpnreport.PartWireGuardKex, "X25519").Classification; got == "" {
		t.Errorf("WireGuard's X25519 was not judged")
	}
	found := false
	for _, line := range append(append([]string{}, verdicts.NonCompliant.Lines()...), verdicts.NotCovered...) {
		found = found || strings.Contains(line, "/etc/swanctl/swanctl.conf allows strongSwan key establishment: ")
	}
	if !found {
		t.Errorf("no summary line for the IPsec key establishment: %v %v", verdicts.NonCompliant, verdicts.NotCovered)
	}
}

// TestVerdictsAreEachConnectionsOwn: one method can be a fallback in one connection,
// half of a hybrid in another and all there is in a third, on the same machine.
func TestVerdictsAreEachConnectionsOwn(t *testing.T) {
	connection := func(name, proposals string) vpnreport.IPsecConnection {
		return vpnreport.IPsecConnection{Software: "strongSwan", Name: name, File: "/" + name, ProposalsSetIn: "/" + name, IKEVersion: "IKEv2", Proposals: proposals,
			KeyEstablishment: []ikereport.AlgorithmReport{ikereport.DescribeKeyEstablishment(19)}}
	}
	tunnel := func(name string, peers, with int) vpnreport.WireGuardTunnel {
		return vpnreport.WireGuardTunnel{Name: name, File: "/" + name, Peers: peers, PeersWithPresharedKey: with,
			KeyEstablishment: []settingreport.Algorithm{{Name: "X25519", Primitives: []string{"X25519"}}}}
	}
	// Whether X25519 is all that protects this one is not known, which is no finding.
	elsewhere := tunnel("elsewhere", 2, 1)
	elsewhere.PeersKeyElsewhere = 1
	report := &machinereport.Report{VPN: &vpnreport.Settings{
		IPsec: []vpnreport.IPsecConnection{
			connection("fallback", "aes256gcm16-prfsha384-ecp256-ke1_mlkem768-ke1_none"),
			connection("hybrid", "aes256gcm16-prfsha384-ecp256-ke1_mlkem768"),
			connection("classical", "aes256gcm16-prfsha384-ecp256")},
		WireGuard: []vpnreport.WireGuardTunnel{tunnel("preshared", 1, 1), tunnel("plain", 1, 0), tunnel("idle", 0, 0), elsewhere},
	}}
	vpn.Subject{}.AnswerEntries(report)
	verdicts := policy.Default(list.All()).JudgeHost(report)
	for _, want := range []struct{ part, item, classification, reason string }{
		{vpnreport.PartVPNKexFallback, "ECP-256 (NIST P-256)", judgement.NotPreferred, "fallback for clients or servers that do not support post-quantum"},
		{vpnreport.PartVPNKexHybrid, "ECP-256 (NIST P-256)", judgement.Compliant, ""},
		{vpnreport.PartVPNKex, "ECP-256 (NIST P-256)", judgement.NonCompliant, "quantum-vulnerable"},
		{vpnreport.PartWireGuardKexPreshared, "X25519", judgement.Compliant, "a pre-shared key also protects the traffic"},
		{vpnreport.PartWireGuardKex, "X25519", judgement.NonCompliant, "quantum-vulnerable"},
	} {
		got := verdicts.Of(want.part, want.item)
		reason := ""
		if len(got.Reasons) > 0 {
			reason = got.Reasons[0].Text
		}
		if got.Classification != want.classification || reason != want.reason {
			t.Errorf("%s: %q (%q), want %q (%q)", want.part, got.Classification, reason, want.classification, want.reason)
		}
	}
	lines := strings.Join(verdicts.NonCompliant.Lines(), "\n")
	for name, bad := range map[string]bool{"/classical ": true, "/plain ": true, "/fallback ": false, "/hybrid ": false, "/preshared ": false, "/idle ": false, "/elsewhere ": false} {
		if strings.Contains(lines, name) != bad {
			t.Errorf("%s in the non-compliant findings: %v, want %v\n%s", name, !bad, bad, lines)
		}
	}
}

// VPN software with no connections is still judged and has its section, as on a machine
// with Tailscale alone.
func TestSoftwareAloneIsPresent(t *testing.T) {
	report := &machinereport.Report{VPNSoftware: []vpnreport.Program{{Name: "Tailscale", Version: "1.106.6", Program: "/usr/sbin/tailscaled"}}}
	if !(vpn.Subject{}).Present(report) || (vpn.Subject{}).Present(&machinereport.Report{}) {
		t.Error("Present does not follow the software found")
	}
	if verdicts := policy.Default(list.All()).JudgeHost(report); len(verdicts.NonCompliant.Lines()) != 0 {
		t.Errorf("findings with no connections: %v", verdicts.NonCompliant.Lines())
	}
}
