package vpn

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/scalar"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/subject/vpn"
)

// writeFile makes a file under root, with its folders.
func writeFile(t *testing.T, root, path, text string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestVPNAnswers checks the answer for each kind of connection and tunnel,
// from the files to the answer that the subject works out from the report.
func TestVPNAnswers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the VPN settings read here are those of Linux and FreeBSD")
	}
	root := t.TempDir()
	// Red Hat's layout: strongSwan under /etc/strongswan, Libreswan in
	// /etc/ipsec.conf (its program pluto is there).
	writeFile(t, root, "/etc/strongswan/swanctl/swanctl.conf", `connections {
    required { proposals = aes256gcm16-prfsha384-ecp256-ke1_mlkem768 }
    optional { proposals = aes256gcm16-prfsha384-ecp256-ke1_mlkem768-ke1_none }
    noneFirst { proposals = aes256gcm16-prfsha384-ecp256-ke1_none-ke1_mlkem768 }
    second { proposals = aes256gcm16-prfsha384-ecp256, aes256gcm16-prfsha384-ecp256-ke1_mlkem768 }
    unset { remote_addrs = 192.0.2.1 }
    both {
        version = 0
        proposals = aes256gcm16-prfsha384-ecp256-ke1_mlkem768
    }
}
`)
	writeFile(t, root, "/etc/strongswan/ipsec.conf", `conn loose
	keyexchange=ikev2
	ike=aes256-sha256-ecp256-ke1_mlkem768
`)
	writeFile(t, root, "/usr/libexec/ipsec/pluto", "")
	writeFile(t, root, "/etc/ipsec.conf", `config setup
include /etc/crypto-policies/back-ends/libreswan.config
conn pq
	ike=aes_gcm256-sha2_256-dh19;addke1=ml_kem_768
conn policy
	right=192.0.2.2
conn old
	keyexchange=ikev1
	ike=aes-sha2;dh19
`)
	writeFile(t, root, "/etc/crypto-policies/back-ends/libreswan.config", "conn %default\n\tike=aes_gcm256-sha2_512-dh19+dh14\n")
	writeFile(t, root, "/etc/wireguard/wg0.conf", "[Interface]\nPrivateKey = a\n[Peer]\nPresharedKey = b\n[Peer]\nPresharedKey = c\n")
	writeFile(t, root, "/etc/wireguard/wg1.conf", "[Interface]\nPrivateKey = a\n[Peer]\nPublicKey = d\n")

	want := map[string]string{
		"strongSwan connection required":  machinereport.ReadyYes,
		"strongSwan connection optional":  machinereport.ReadyYes, // a peer that prefers ML-KEM gets it
		"strongSwan connection noneFirst": machinereport.ReadyNo,  // and here it does not
		"strongSwan connection second":    machinereport.ReadyNo,
		"strongSwan connection unset":     machinereport.ReadyNo,
		"strongSwan connection both":      machinereport.ReadyYes, // IKEv1 accepted too
		"strongSwan connection loose":     machinereport.ReadyYes, // ike= without "!", so the default proposals come after
		"Libreswan connection pq":         machinereport.ReadyYes,
		"Libreswan connection policy":     machinereport.ReadyNo, // the crypto policy's list
		"Libreswan connection old":        machinereport.ReadyNo, // IKEv1
		"WireGuard tunnel wg0 (wg-quick)": machinereport.ReadyYes,
		"WireGuard tunnel wg1 (wg-quick)": machinereport.ReadyNo,
	}
	report := &machinereport.Report{FIPSMode: scalar.No}
	collectVPN(report, root)
	vpn.Subject{}.AnswerEntries(report)
	if report.VPN == nil {
		t.Fatal("no VPN settings found")
	}
	parts := vpn.Subject{}.Stacks(report)
	if len(parts) != len(want) {
		t.Errorf("%d parts, want %d: %+v", len(parts), len(want), parts)
	}
	for _, part := range parts {
		if answer, known := want[part.What]; !known || answer != part.PostQuantum {
			t.Errorf("%s: %s (%s), want %q", part.What, part.PostQuantum, part.Why, answer)
		}
	}
	for _, c := range report.VPN.IPsec {
		if c.Name == "policy" && c.ProposalsSetIn != "/etc/crypto-policies/back-ends/libreswan.config" {
			t.Errorf("policy: proposals set in %q", c.ProposalsSetIn)
		}
		if c.Name == "pq" && (len(c.KeyEstablishment) != 2 || c.KeyEstablishment[1].Name != "ML-KEM-768" || c.KeyEstablishment[0].Primitives[0] != "P-256") {
			t.Errorf("pq: key establishment methods %+v", c.KeyEstablishment)
		}
	}

	// In FIPS mode, Libreswan refuses ML-KEM; strongSwan does not.
	report = &machinereport.Report{FIPSMode: scalar.Yes}
	collectVPN(report, root)
	vpn.Subject{}.AnswerEntries(report)
	for _, part := range (vpn.Subject{}).Stacks(report) {
		switch part.What {
		case "Libreswan connection pq":
			if part.PostQuantum != machinereport.ReadyNo {
				t.Errorf("FIPS: Libreswan pq is %s", part.PostQuantum)
			}
		case "strongSwan connection required":
			if part.PostQuantum != machinereport.ReadyYes {
				t.Errorf("FIPS: strongSwan required is %s", part.PostQuantum)
			}
		}
	}

	// The installed Libreswan's version: ML-KEM only from 5.4, and an
	// additional round enforced only from 5.4.2.
	for version, answer := range map[string]string{"5.4.2-1.el10_3": machinereport.ReadyYes, "5.4.1-1.fc43": machinereport.ReadyNo, "4.12_4": machinereport.ReadyNo, "1:5.5.0-1": machinereport.ReadyYes} {
		report = &machinereport.Report{FIPSMode: scalar.No, Packages: []softwarereport.Package{{Manager: "rpm", Name: "libreswan", Version: version}}}
		collectVPN(report, root)
		vpn.Subject{}.AnswerEntries(report)
		for _, part := range (vpn.Subject{}).Stacks(report) {
			if part.What == "Libreswan connection pq" && part.PostQuantum != answer {
				t.Errorf("Libreswan %s: %s (%s), want %s", version, part.PostQuantum, part.Why, answer)
			}
		}
	}

	// Nothing found: nothing recorded.
	report = &machinereport.Report{}
	collectVPN(report, t.TempDir())
	if report.VPN != nil {
		t.Errorf("VPN settings found on an empty disk: %+v", report.VPN)
	}
}

// On Windows the report says that VPN settings are not read, as a missing section would
// look like a machine with no VPN. Elsewhere it does not.
func TestWindowsNote(t *testing.T) {
	report := &machinereport.Report{}
	Collector{}.Collect(report, t.TempDir(), nil)
	if said := strings.Contains(strings.Join(report.Notes, "\n"), windowsNote); said != (runtime.GOOS == "windows") {
		t.Errorf("on %s the notes are %q", runtime.GOOS, report.Notes)
	}
}

// A machine that runs Routing and Remote Access may be a VPN server, and the note says so.
func TestNoteForAVPNServer(t *testing.T) {
	const says = "Routing and Remote Access is running"
	if note := noteForWindows(true); !strings.Contains(note, says) || !strings.HasSuffix(note, "scan it over the network.") {
		t.Errorf("running: %q", note)
	}
	if note := noteForWindows(false); strings.Contains(note, says) || !strings.HasSuffix(note, "scan it over the network.") {
		t.Errorf("not running: %q", note)
	}
}

// The problem reads well for one connection and for several.
func TestNetworkManagerProblem(t *testing.T) {
	for n, want := range map[int]string{1: "1 NetworkManager connection, as only root may read it.", 2: "2 NetworkManager connections, as only root may read them."} {
		if got := networkManagerProblem(n); !strings.Contains(got, want) {
			t.Errorf("%d: %q", n, got)
		}
	}
}
