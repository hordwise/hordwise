package vpn

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/vpnreport"
)

// TestAnswersFromTheReport: what a report holds is enough for the answers, as
// for one that was saved on another machine.
func TestAnswersFromTheReport(t *testing.T) {
	const both = "aes256gcm16-prfsha384-ecp256-ke1_mlkem768"
	for _, test := range []struct {
		entry        vpnreport.IPsecConnection
		fips         scalar.Tri
		answer, says string
	}{
		{vpnreport.IPsecConnection{Software: "strongSwan", IKEVersion: "IKEv2", Proposals: both}, scalar.Yes, machinereport.ReadyYes, "requires ML-KEM-768"},
		{vpnreport.IPsecConnection{Software: "strongSwan", IKEVersion: "IKEv2", Proposals: both, AddsDefault: true}, scalar.No, machinereport.ReadyYes, "also adds its default proposals"},
		{vpnreport.IPsecConnection{Software: "strongSwan", IKEVersion: "IKEv1 or IKEv2", Proposals: both}, scalar.No, machinereport.ReadyYes, "also accepts IKEv1"},
		{vpnreport.IPsecConnection{Software: "strongSwan", IKEVersion: "IKEv2", Proposals: both + "-ke1_none"}, scalar.No, machinereport.ReadyYes, "but also accepts connections without it"},
		{vpnreport.IPsecConnection{Software: "strongSwan", IKEVersion: "IKEv2", Proposals: "aes256-sha256-ecp256, " + both}, scalar.No, machinereport.ReadyNo, "puts classical key establishment first"},
		{vpnreport.IPsecConnection{Software: "strongSwan", IKEVersion: "IKEv2", Proposals: "aes256-sha256-ecp256"}, scalar.No, machinereport.ReadyNo, "no ML-KEM in its proposals"},
		{vpnreport.IPsecConnection{Software: "strongSwan", IKEVersion: "IKEv2"}, scalar.No, machinereport.ReadyNo, "strongSwan's default proposals have no ML-KEM"},
		{vpnreport.IPsecConnection{Software: "strongSwan", IKEVersion: "IKEv1", Proposals: both}, scalar.No, machinereport.ReadyNo, "IKEv1, which has no"},
		{vpnreport.IPsecConnection{Software: "Libreswan", IKEVersion: "IKEv2", Proposals: "aes_gcm256-sha2_256-dh19;addke1=ml_kem_768"}, scalar.Yes, machinereport.ReadyNo, "Libreswan refuses ML-KEM in FIPS mode"},
	} {
		report := &machinereport.Report{FIPSMode: test.fips, VPN: &vpnreport.Settings{IPsec: []vpnreport.IPsecConnection{test.entry}}}
		Subject{}.AnswerEntries(report)
		if got := report.VPN.IPsec[0]; got.PostQuantum != test.answer || !strings.Contains(got.Why, test.says) {
			t.Errorf("%s %q: %s (%s), want %s with %q", test.entry.Software, test.entry.Proposals, got.PostQuantum, got.Why, test.answer, test.says)
		}
	}
}

func TestWireGuardAnswers(t *testing.T) {
	for _, test := range []struct {
		peers, with, elsewhere int
		answer, says           string
	}{
		{0, 0, 0, "", "no peers"},
		{2, 2, 0, machinereport.ReadyYes, "every peer"},
		{2, 1, 1, machinereport.ReadyUnknown, "1 peer is kept outside"},
		{2, 0, 0, machinereport.ReadyNo, "no peer has a pre-shared key"},
		{3, 1, 1, machinereport.ReadyNo, "1 of 3 peers has no pre-shared key"},
	} {
		entry := vpnreport.WireGuardTunnel{Peers: test.peers, PeersWithPresharedKey: test.with, PeersKeyElsewhere: test.elsewhere}
		answerWireGuard(&entry)
		if entry.PostQuantum != test.answer || !strings.Contains(entry.Why, test.says) {
			t.Errorf("%+v: %q (%s)", test, entry.PostQuantum, entry.Why)
		}
	}
}
