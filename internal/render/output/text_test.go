package output

// These tests build small example reports by hand and check that the text
// output contains the important lines.

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/cryptopolicyreport"
	"github.com/hordwise/hordwise/internal/data/report/goreport"
	"github.com/hordwise/hordwise/internal/data/report/httpreport"
	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/javareport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/opensslreport"
	"github.com/hordwise/hordwise/internal/data/report/oraclereport"
	"github.com/hordwise/hordwise/internal/data/report/policyinfo"
	"github.com/hordwise/hordwise/internal/data/report/pptpreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/trustreport"
	"github.com/hordwise/hordwise/internal/data/report/vncreport"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/judge/readiness"
	"github.com/hordwise/hordwise/internal/scan/scanner"
	"github.com/hordwise/hordwise/internal/subject/list"
	"github.com/hordwise/hordwise/internal/subject/vnc"
)

func TestWriteTextTLS(t *testing.T) {
	report := &netreport.Service{
		Target:            netreport.Target{Host: "example.test", Port: 443, IPAddress: "192.0.2.1"},
		Protocol:          scanner.ProtocolTLS,
		StartTLS:          "ldap",
		ProtocolName:      "LDAP (StartTLS)",
		ProtocolDetection: "detected automatically",
		ScanStarted:       time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC),
		Verdicts:          &judgement.Verdicts{Policy: &policyinfo.Info{Name: "Test policy", Version: "1", Source: "built-in"}},
		TLS: &tlsreport.Report{
			ProtocolVersions: []tlsreport.VersionReport{
				{Version: "TLS 1.2", Supported: true},
				{Version: "TLS 1.0", Supported: false},
			},
			KeyEstablishment: tlsreport.KeyEstablishmentReport{
				TLS13Groups:    []tlsreport.GroupReport{{ID: "0x11EC", Name: "X25519MLKEM768", Type: "hybrid post-quantum", Primitives: []string{"X25519", "ML-KEM-768"}}},
				TLS12DHEGroups: []tlsreport.DHEGroupReport{{Bits: 2048}},
			},
			CipherSuites: []tlsreport.CipherSuiteListing{{
				Version: "TLS 1.2",
				Suites:  []tlsreport.CipherSuiteReport{{ID: "0xC02F", Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KeyEstablishment: "ECDHE", Authentication: "RSA"}},
			}},
			Certificates: []tlsreport.CertificateReport{{
				Subject:           "CN=example.test",
				PublicKey:         certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256"},
				SHA256Fingerprint: "ab12",
				VerificationError: "x509: certificate signed by unknown authority",
			}},
			Problems: []string{"something odd"},
		},
	}
	verdicts := judged(
		[4]string{tlsreport.PartDHEGroup, tlsreport.DHEGroupItem(2048), "compliant-not-preferred", ""},
		[4]string{tlsreport.PartEndEntityKey, "ab12", "non-compliant", "P-256: moving away from P-256"})
	verdicts.NonCompliant = judgement.PlainFindings("Certificate key: ECDSA P-256 (moving away from P-256)")
	verdicts.NotCovered = []string{"Cipher suite: TLS_MYSTERY"}
	withTLSVerdicts(report.Verdicts, verdicts)

	var out bytes.Buffer
	if err := WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()

	for _, want := range []string{
		"example.test port 443 (IP address 192.0.2.1)",
		"Protocol:   LDAP (StartTLS)",
		"Detection:  detected automatically",
		"TLS 1.0  no",
		"X25519MLKEM768",
		"TLS 1.2 and older: DHE prime sizes",
		"2048 bits  Finite-field Diffie-Hellman  compliant (not preferred)",
		"Policy:     Test policy, version 1 (built-in)",
		headed("NON-COMPLIANT FINDINGS") + "\n  This section lists everything that the policy does not accept, with the reason. Each is a security risk that should be assessed.\n\n  * Certificate key: ECDSA P-256",
		headed("NOT COVERED BY POLICY") + "\n  This section lists the items that the policy has no rule for. They are neither compliant nor non-compliant.\n\n  * Cipher suite: TLS_MYSTERY",
		"ECDSA P-256 [non-compliant] (P-256: moving away from P-256)",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256  0xC02F  ECDHE",
		"ECDSA P-256",
		"no. It does not lead to a certificate authority that the scanning machine trusts.",
		"TLS 1.2 and older: ECDHE curves\n  -------------------------------\n    None were found.",
		"* Something odd.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output is missing %q\n--- output ---\n%s", want, text)
		}
	}
}

// TestWriteTextSQLServer checks that SQL Server's two TLS reports (TDS 7.x
// and strict TDS 8.0) are both shown, each under its own banner.
func TestWriteTextSQLServer(t *testing.T) {
	report := &netreport.Service{
		Target:       netreport.Target{Host: "sql.test", Port: 1433, IPAddress: "192.0.2.1"},
		Protocol:     scanner.ProtocolTLS,
		StartTLS:     "mssql",
		ProtocolName: "SQL Server (TLS inside TDS 7.x, and strict TDS 8.0)",
		Verdicts:     &judgement.Verdicts{Policy: &policyinfo.Info{Name: "Test policy", Source: "built-in"}},
		TLS: &tlsreport.Report{
			ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}, {Version: "TLS 1.3", Supported: false}},
		},
		MSSQLStrict: &tlsreport.Report{
			ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}, {Version: "TLS 1.3", Supported: true}},
		},
	}

	var out bytes.Buffer
	if err := WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()

	usual := strings.Index(text, "# SQL SERVER, USUAL ENCRYPTION (TDS 7.x: TLS INSIDE TDS PACKETS) #")
	strict := strings.Index(text, "# SQL SERVER, STRICT ENCRYPTION (TDS 8.0: TLS FROM THE FIRST BYTE) #")
	if usual < 0 || strict < 0 || strict < usual {
		t.Fatalf("banners missing or out of order\n--- output ---\n%s", text)
	}
	if !strings.Contains(text[usual:strict], "TLS 1.3  no") {
		t.Errorf("TDS 7.x part should show TLS 1.3 unsupported\n%s", text[usual:strict])
	}
	if !strings.Contains(text[strict:], "TLS 1.3  yes") {
		t.Errorf("strict part should show TLS 1.3 supported\n%s", text[strict:])
	}
}

func TestWriteTextOracle(t *testing.T) {
	report := &netreport.Service{
		Target:       netreport.Target{Host: "db.test", Port: 1521, IPAddress: "192.0.2.1"},
		Protocol:     "oracle",
		ProtocolName: "Oracle Database (Oracle Net, no TLS)",
		Verdicts:     &judgement.Verdicts{Policy: &policyinfo.Info{Name: "Test policy", Source: "built-in"}},
		Oracle: &oraclereport.Report{
			ListenerDetected: true,
			ListenerReply:    "refused the connection, as expected", ListenerError: "12514 (unknown service)",
			ListenerVersion: "19.0.0.0.0",
			Encryption:      "Native Network Encryption or none",
			Primitives:      []string{"Oracle-NNE"},
			Notes:           []string{"Use TCPS."},
		},
	}
	verdicts := judged([4]string{oraclereport.PartOracleNet, oraclereport.ItemOracleNet, "non-compliant", "Oracle-NNE: not quantum-safe"})
	verdicts.NonCompliant = judgement.PlainFindings("Encryption: Oracle Net without TLS (Oracle-NNE: not quantum-safe)")
	report.Verdicts.Subjects = map[string]*judgement.Report{"oracle": verdicts}

	var out bytes.Buffer
	if err := WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Key establishment:  No PQ (Oracle Net has no post-quantum key establishment)",
		"ORACLE NET LISTENER",
		"Listener found:    yes",
		"Listener reply:    refused the connection, as expected",
		"Listener error:    12514 (unknown service)",
		"Listener version:  19.0.0.0.0",
		"Encryption:        Native Network Encryption or none [non-compliant] (not quantum-safe)",
		"* Encryption: Oracle Net without TLS",
		"* Use TCPS.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output is missing %q\n--- output ---\n%s", want, text)
		}
	}
}

func TestWriteTextPPTP(t *testing.T) {
	report := &netreport.Service{
		Target:       netreport.Target{Host: "vpn.test", Port: 1723, IPAddress: "192.0.2.1"},
		Protocol:     "pptp",
		ProtocolName: "PPTP VPN",
		Verdicts:     &judgement.Verdicts{Policy: &policyinfo.Info{Name: "Test policy", Source: "built-in"}},
		PPTP: &pptpreport.Report{
			ServerDetected:  true,
			ServerReply:     "accepted the control connection",
			ProtocolVersion: "1.0",
			Vendor:          "Linux",
			Security:        "no public-key cryptography: MS-CHAPv2 login, MPPE (RC4) encryption",
			Primitives:      []string{"PPTP"},
		},
	}
	verdicts := judged([4]string{pptpreport.PartPPTP, pptpreport.ItemPPTP, "non-compliant", "PPTP: broken"})
	verdicts.NonCompliant = judgement.PlainFindings("VPN protocol: PPTP (PPTP: broken)")
	report.Verdicts.Subjects = map[string]*judgement.Report{"pptp": verdicts}

	var out bytes.Buffer
	if err := WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Key establishment:  No PQ (PPTP has no post-quantum key establishment)",
		"PPTP VPN SERVER",
		"Server found:       yes",
		"Vendor:             Linux",
		"Host name:          (none)",
		"Security:           no public-key cryptography: MS-CHAPv2 login, MPPE (RC4) encryption [non-compliant] (broken)",
		"* VPN protocol: PPTP (PPTP: broken)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output is missing %q\n--- output ---\n%s", want, text)
		}
	}
}

func TestWriteTextSSH(t *testing.T) {
	report := &netreport.Service{
		Target:   netreport.Target{Host: "example.test", Port: 22, IPAddress: "192.0.2.1"},
		Protocol: "ssh",
		SSH: &sshreport.Report{
			ServerBanner:     "SSH-2.0-OpenSSH_10.0",
			KeyEstablishment: []sshreport.AlgorithmReport{{Name: "mlkem768x25519-sha256", Type: "hybrid post-quantum", Description: "ML-KEM-768 combined with X25519"}},
			HostKeys: []sshreport.HostKeyReport{{
				KeyType: "ssh-rsa", Algorithm: "RSA", Bits: 3072,
				SHA256Fingerprint: "SHA256:abc", UsedFor: []string{"rsa-sha2-512", "rsa-sha2-256"},
			}},
		},
	}

	var out bytes.Buffer
	if err := WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()

	for _, want := range []string{
		"SSH-2.0-OpenSSH_10.0",
		"mlkem768x25519-sha256  Hybrid post-quantum",
		"RSA 3072 bits",
		"rsa-sha2-512, rsa-sha2-256",
		headed("PROBLEMS") + "\n  This section lists anything the scan could not do, which may leave the report incomplete.\n\n  None were found.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output is missing %q\n--- output ---\n%s", want, text)
		}
	}
}

func TestWriteTextIKE(t *testing.T) {
	report := &netreport.Service{
		Target:       netreport.Target{Host: "vpn.example.test", Port: 500, IPAddress: "192.0.2.1"},
		Protocol:     "ike",
		ProtocolName: "IKE / IPsec VPN (UDP)",
		IKE: &ikereport.Report{
			IKEv2Supported: true,
			IKEv1:          "IKEv1 is enabled: the server accepted an IKEv1 proposal",
			IKEv1Detected:  true,
			Encryption: []ikereport.AlgorithmReport{
				{Name: "AES-GCM-16 (256-bit key)"},
				{Name: "3DES"},
			},
			ServerChoice: &ikereport.ServerChoiceReport{Encryption: "AES-GCM-16 (256-bit key)", PRF: "HMAC-SHA2-256", KeyEstablishment: "Curve25519"},
		},
	}
	verdicts := judged(
		[4]string{ikereport.PartEncryption, "AES-GCM-16 (256-bit key)", "compliant", ""},
		[4]string{ikereport.PartEncryption, "3DES", "non-compliant", "64-bit block size; deprecated"})
	verdicts.NonCompliant = judgement.PlainFindings("Encryption: 3DES (64-bit block size; deprecated)")
	report.Verdicts = &judgement.Verdicts{Subjects: map[string]*judgement.Report{"ike": verdicts}}

	var out bytes.Buffer
	if err := WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Protocol:   IKE / IPsec VPN (UDP)",
		"IKEv1:  yes",
		"* Encryption: 3DES (64-bit block size; deprecated)",
		"3DES                      non-compliant (64-bit block size; deprecated)",
		"Key establishment:  Curve25519",
		"PROTOCOL VERSIONS",
		headed("KEY ESTABLISHMENT") + "\n  Key establishment is how two parties agree their encryption keys. If it is not post-quantum, traffic recorded today could be decrypted by a future quantum computer. This is known as Harvest Now, Decrypt Later (HNDL).\n\n  IKEv2 agrees its first keys in one exchange. A second exchange can then add post-quantum key establishment.\n\n  The tables are in Hordwise's own order, best first.\n\n  Additional key establishment (post-quantum)\n  -------------------------------------------\n    None were found.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output is missing %q\n--- output ---\n%s", want, text)
		}
	}
}

// TestIKEFullOfferRefused: a server that accepted some algorithms, but not the full
// offer, is not said to ask for no certificates or to announce nothing.
func TestIKEFullOfferRefused(t *testing.T) {
	got := drawn(document{subjects: list.All()}, func(d *document) {
		writeReport(d, &netreport.Service{IKE: &ikereport.Report{IKEv2Supported: true, IKEv1: "not detected",
			KeyEstablishment: []ikereport.AlgorithmReport{{Name: "Curve25519"}}}})
	})
	const notKnown = "Not known, as the server did not accept the full offer, or did not answer it."
	wantInOrder(t, got, "AUTHENTICATION\n", notKnown, "SERVER'S CHOICE\n", notKnown, "FEATURES ANNOUNCED\n", notKnown)
	wantNone(t, got, "asks for certificates", "The server picked these")

	got = drawn(document{subjects: list.All()}, func(d *document) {
		writeReport(d, &netreport.Service{IKE: &ikereport.Report{IKEv1: "not detected", Problems: []string{ikereport.OnlyCookies + " again"}}})
	})
	wantInOrder(t, got, "Unknown (it answered, but only to ask for a cookie)", "IKEv2:  not known. The server answered, but only to ask for a cookie.\n")

	// No answer at all is not a "no".
	got = drawn(document{subjects: list.All()}, func(d *document) {
		writeReport(d, &netreport.Service{IKE: &ikereport.Report{IKEv1: "not detected", Problems: []string{ikereport.NoIKEv2Answer + ". The port may be closed"}}})
	})
	wantInOrder(t, got, "IKEv2:  no answer\n", "IKEv1:  not detected\n")

}

// TestQUICReport: only TLS 1.3 is in the report of a QUIC service, and a scan that got
// no connection claims nothing, in results of any age.
func TestQUICReport(t *testing.T) {
	text := func(tls *tlsreport.Report) string {
		return drawn(document{subjects: list.All()}, func(d *document) {
			writeReport(d, &netreport.Service{Protocol: netreport.ProtocolQUIC, TLS: tls})
		})
	}
	versions := func(supported bool) []tlsreport.VersionReport {
		return []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: supported}}
	}
	got := text(&tlsreport.Report{ProtocolVersions: versions(true)})
	wantInOrder(t, got, "TLS 1.3 groups\n", "CIPHER SUITES\n", "SIGNATURE SCHEMES\n", "A QUIC scan does not test signature schemes.\n", "CERTIFICATES\n")
	wantNone(t, got, "TLS 1.2 and older:", "TLS 1.2\n", "RSA key transport", "certificate was presented")
	for problem, want := range map[string][2]string{
		tlsreport.NoQUICAnswer + ". It":                        {"the server did not answer", "no answer"},
		tlsreport.QUICFailed + ": x":                           {"no QUIC connection succeeded", "not known"},
		tlsreport.QUICRefused + ". It":                         {"the connection was refused", "not known"},
		tlsreport.QUICRefused + ". Give one with `--sni NAME`": {"the connection was refused, perhaps because the server needs a host name", "not known"},
		tlsreport.NoUDPPort + ": x":                            {"no QUIC connection succeeded", "not known"},
	} {
		got := text(&tlsreport.Report{ProtocolVersions: versions(false), Problems: []string{problem}})
		wantInOrder(t, got, "Unknown ("+want[0]+")", "TLS 1.3  "+want[1]+"\n", "PROBLEMS\n")
		wantNone(t, got, "KEY ESTABLISHMENT\n", "CIPHER SUITES\n", "CERTIFICATES\n")
	}
}

func TestWriteTextRedirect(t *testing.T) {
	report := &netreport.Service{
		Target:       netreport.Target{Host: "vpn.example.test", Port: 443, IPAddress: "192.0.2.1"},
		ProtocolName: "HTTPS (TLS)",
		Verdicts:     &judgement.Verdicts{Policy: &policyinfo.Info{Name: "Test policy", Source: "built-in"}},
		TLS:          &tlsreport.Report{},
		HTTPS: &httpreport.Report{Requested: "https://vpn.example.test/", Status: "302 Found",
			Location: "https://gw2.example.test/portal", LocationSource: "javascript", RedirectNote: "scanned: see the redirect target's report"},
		RedirectScan: &netreport.Service{
			Target:            netreport.Target{Host: "gw2.example.test", Port: 443, IPAddress: "192.0.2.2"},
			ProtocolDetection: "followed an HTTPS redirect from vpn.example.test port 443",
			Verdicts:          &judgement.Verdicts{Policy: &policyinfo.Info{Name: "Test policy", Source: "built-in"}},
			TLS:               &tlsreport.Report{},
			HTTPS:             &httpreport.Report{Requested: "https://gw2.example.test/", Status: "200 OK"},
		},
	}
	var out bytes.Buffer
	if err := WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"HTTPS REQUEST", "Redirects to:", "https://gw2.example.test/portal", "JavaScript in the page", "302 Found",
		"REDIRECT TARGET: GW2.EXAMPLE.TEST PORT 443", "gw2.example.test port 443 (IP address 192.0.2.2)",
		"followed an HTTPS redirect", "200 OK",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

// TestWriteTextQUIC: the QUIC (HTTP/3) service a web server advertised is
// written after the HTTPS request, under its own banner, and the summary
// lines at the top cover both (here the TCP side has a post-quantum group
// and the QUIC side none).
func TestWriteTextQUIC(t *testing.T) {
	version := []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}
	tcp := &tlsreport.Report{ProtocolVersions: version}
	tcp.KeyEstablishment.TLS13Groups = []tlsreport.GroupReport{{Name: "X25519MLKEM768", Type: "hybrid post-quantum (elliptic curve + ML-KEM)", Primitives: []string{"X25519", "ML-KEM-768"}}}
	quic := &tlsreport.Report{ProtocolVersions: version}
	quic.KeyEstablishment.TLS13Groups = []tlsreport.GroupReport{{Name: "x25519", Type: "classical"}}
	report := &netreport.Service{
		Target:       netreport.Target{Host: "www.example.test", Port: 443, IPAddress: "192.0.2.1"},
		ProtocolName: "HTTPS (TLS)",
		Verdicts:     &judgement.Verdicts{Policy: &policyinfo.Info{Name: "Test policy", Source: "built-in"}},
		TLS:          tcp,
		HTTPS: &httpreport.Report{Requested: "https://www.example.test/", Status: "200 OK",
			HTTP3: `h3=":443"; ma=86400`, HTTP3Note: "scanned: see the QUIC report"},
		QUICScan: &netreport.Service{
			Target:            netreport.Target{Host: "www.example.test", Port: 443, IPAddress: "192.0.2.1"},
			ProtocolName:      "QUIC (HTTP/3)",
			ProtocolDetection: "advertised by the HTTPS server on www.example.test port 443 (Alt-Svc)",
			Verdicts:          &judgement.Verdicts{Policy: &policyinfo.Info{Name: "Test policy", Source: "built-in"}},
			TLS:               quic,
		},
	}
	var out bytes.Buffer
	if err := WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Key establishment:  PQ only (X25519MLKEM768)",
		"HTTP/3:             Key establishment not ready (a separate service: see the QUIC report below)",
		"Key establishment:  No PQ (no post-quantum key establishment)",
		"HTTP/3:          advertised on UDP port 443\n  HTTP/3 scanned:  yes. See the QUIC report",
		"QUIC (HTTP/3): WWW.EXAMPLE.TEST UDP PORT 443",
		"advertised by the HTTPS server on www.example.test port 443 (Alt-Svc)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

func TestWriteHostText(t *testing.T) {
	report := &machinereport.Report{
		Machine: machinereport.Machine{HostName: "web01", OS: "linux", Architecture: "amd64", OSName: "Red Hat Enterprise Linux 9.9 (Plow)",
			OSID: "rhel", OSVersion: "9.9", MachineID: "0123456789abcdef", MachineIDSource: "system",
			Addresses: []string{"10.0.0.5", "2001:db8::5"}, Administrator: scalar.No},
		Libraries: []softwarereport.Library{{Name: "OpenSSL", UpstreamVersion: "3.5.9", Path: "/usr/lib64/libcrypto.so.3",
			Package: &softwarereport.Package{Manager: "rpm", Name: "openssl-libs", Version: "3.5.9-1.el9_9"},
		}},
		Verdicts: judged(
			[4]string{softwarereport.PartLibrary, "/usr/lib64/libcrypto.so.3", "compliant"},
			[4]string{cryptopolicyreport.PartPolicyTLSVersion, "TLS 1.2", "compliant-not-preferred", "TLS-1.2: TLS 1.3 is preferred"},
			[4]string{cryptopolicyreport.PartPolicyTLSScheme, "rsa_pkcs1_sha1 (legacy)", "non-compliant", "SHA-1"},
			[4]string{trustreport.PartTrustedRoot, "fine", "compliant"},
			[4]string{trustreport.PartTrustedRoot, "p256", "non-compliant", "P-256 CA"},
			[4]string{trustreport.PartTrustedRoot, "public1", "non-compliant", "ECDSA: " + judgement.RootKeyReason},
			[4]string{trustreport.PartTrustedRoot, "public2", "non-compliant", "RSA: " + judgement.RootKeyReason}),
		Notes: []string{"a note"}, Problems: []string{},
		FIPSMode: scalar.No, PackageManager: "rpm",
		Packages: []softwarereport.Package{{Manager: "rpm", Name: "crypto-policies", Version: "20260714-1.git65b74f7.el9"}},
		CryptoPolicy: &cryptopolicyreport.Policy{Name: "DEFAULT:PQ", Files: []string{"/etc/crypto-policies/back-ends/opensslcnf.config"},
			TLSVersions:         []settingreport.Algorithm{{Name: "TLS 1.2"}},
			TLSGroupsNote:       "not set by the policy: OpenSSL's own default groups apply",
			TLSSignatureSchemes: []settingreport.Algorithm{{Name: "rsa_pkcs1_sha1 (legacy)"}}},
		OpenSSLConfigs: []opensslreport.Config{{Path: "/etc/pki/tls/openssl.cnf", Libraries: []string{"/usr/lib64/libcrypto.so.3"},
			UsesCryptoPolicy: true, Providers: []string{"default"}, Includes: []string{"/etc/pki/tls/openssl.d"}}},
		TrustStores: []trustreport.Store{{Kind: "system", Path: "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
			AlsoAt: []string{"/etc/pki/tls/cert.pem"}, UsedBy: []string{"/usr/lib64/libcrypto.so.3"}, ExpiredLeftOut: 2,
			Roots: []trustreport.Root{
				{Subject: "CN=Fine Root", SHA256Fingerprint: "fine", PublicKey: certinfo.PublicKeyReport{Algorithm: "Ed25519"}},
				{Subject: "CN=P-256 Root", SHA256Fingerprint: "p256", PublicKey: certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256"}},
				{Subject: "CN=Public One", SHA256Fingerprint: "public1", Source: trustreport.SourceDistribution, PublicKey: certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 384, Curve: "P-384"}},
				{Subject: "CN=Public Two", SHA256Fingerprint: "public2", Source: trustreport.SourceDistribution, PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}}}}},
		RefusedCAs: []trustreport.RefusedCAs{{Path: "/etc/pki/ca-trust/source/blocklist", Count: 1}}}
	report.PQReadiness = readiness.Assess(list.All(), report)
	var text strings.Builder
	if err := WriteHostText(list.All(), &text, report); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"HORDWISE MACHINE REPORT", "web01", "0123456789abcdef (made from the operating system's machine ID)",
		"Red Hat Enterprise Linux 9.9 (Plow)", "10.0.0.5, 2001:db8::5", "Run as root:", "no",
		headed("TLS"), "SOFTWARE", "OpenSSL 3.5.9", "compliant",
		"FIPS mode:", "Packages from:",
		"CRYPTO POLICY", "Policy:     DEFAULT:PQ (set with `update-crypto-policies`)", "TLS 1.2", "compliant (TLS-1.2: TLS 1.3 is preferred)", "Not set by the policy: OpenSSL's own default groups apply.",
		"rsa_pkcs1_sha1 ", "non-compliant (SHA-1)",
		"\n  OPENSSL CONFIGURATION\n  ---------------------\n    This section lists the settings files that OpenSSL reads. They can change which algorithms the programs that use OpenSSL offer.\n\n    /etc/pki/tls/openssl.cnf\n    ------------------------\n", "Uses the crypto policy:", "Providers switched on:", "default",
		"TRUST STORES", "STORE", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "system", "IDENTICAL COPIES", "/etc/pki/tls/cert.pem", "2 expired",
		"Non-compliant root certificates", "CN=P-256 Root", "non-compliant (P-256 CA)",
		"Disabled root certificates", "/etc/pki/ca-trust/source/blocklist  1",
		"NOTES", "* A note.", "PROBLEMS", "None were found."} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("missing %q in:\n%s", want, text.String())
		}
	}
	// The cryptography packages are in the JSON report only (not on
	// Windows, where the installed programs are listed).
	if strings.Contains(text.String(), "20260714-1.git65b74f7.el9") {
		t.Errorf("the packages are listed in:\n%s", text.String())
	}
	if strings.Contains(text.String(), "CN=Fine Root") {
		t.Error("a root needing no attention is listed in the text")
	}
	// Roots that fail only for a quantum-vulnerable key are counted, not listed.
	if strings.Contains(text.String(), "CN=Public One") || strings.Contains(text.String(), "CN=Public Two") ||
		!strings.Contains(text.String(), "2 root certificates that came with the system or its software have quantum-vulnerable keys") {
		t.Errorf("distribution roots are listed, or not counted, in:\n%s", text.String())
	}
}

// TestHostReportLayout checks that the host report starts like every other
// report: the details and the two summary lines, with PROBLEMS last
// (shown even when there are none). Unlike the others, its findings come
// near the end, and only when some are not shown in their own section.
func TestHostReportLayout(t *testing.T) {
	report := &machinereport.Report{
		Machine:     machinereport.Machine{HostName: "web01"},
		PQReadiness: &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, machinereport.ReadyYes, machinereport.AnswerSSH, machinereport.ReadyNo, machinereport.AnswerCertificate, machinereport.ReadyNo)},
		Problems:    []string{}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	order := []string{"Policy:", "Key establishment:  PQ in some software (TLS ready, SSH not ready, no VPN found)",
		"Authentication:     Classical",
		"PQ readiness:       Key establishment not ready",
		headed("PROBLEMS") + "\n  This section lists anything the scan could not do, which may leave the report incomplete.\n\n  None were found."}
	last := -1
	for _, want := range order {
		at := strings.Index(text, want)
		if at < 0 {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
		if at < last {
			t.Errorf("%q is out of order in:\n%s", want, text)
		}
		last = at
	}
}

// TestWriteTextRemovesControlCharacters checks that a server cannot send
// codes to the terminal through its banner, or add lines of its own to the
// report through a certificate field.
func TestWriteTextRemovesControlCharacters(t *testing.T) {
	report := &netreport.Service{
		Target:   netreport.Target{Host: "example.test", Port: 22, IPAddress: "192.0.2.1"},
		Protocol: "ssh",
		Verdicts: &judgement.Verdicts{Policy: &policyinfo.Info{Name: "Test policy"}},
		SSH: &sshreport.Report{
			ServerBanner: "SSH-2.0-Evil\x1b]0;title\x07\x1b[2J\u009b31m",
			Problems:     []string{"first line\n  * a line of its own"},
		},
	}

	var out bytes.Buffer
	if err := WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, bad := range []string{"\x1b", "\x07", "\u009b"} {
		if strings.Contains(text, bad) {
			t.Errorf("the report still holds the control character %q:\n%s", bad, text)
		}
	}
	if !strings.Contains(text, "SSH-2.0-Evil") {
		t.Errorf("the banner is missing:\n%s", text)
	}
	if strings.Contains(text, "\n  * a line of its own") {
		t.Errorf("a problem's line break started a new line in the report:\n%s", text)
	}
}

// A DTLS report is worded for DTLS, and has no empty DTLS 1.3 sections.
func TestWriteTextDTLS(t *testing.T) {
	report := &netreport.Service{
		Target:   netreport.Target{Host: "coap.test", Port: 5684, IPAddress: "192.0.2.5"},
		Protocol: netreport.ProtocolDTLS,
		TLS: &tlsreport.Report{
			ProtocolVersions: []tlsreport.VersionReport{{Version: "DTLS 1.2", Supported: true}, {Version: "DTLS 1.3"}},
			KeyEstablishment: tlsreport.KeyEstablishmentReport{
				TLS12ECDHECurves: []tlsreport.GroupReport{{ID: "0x0017", Name: "secp256r1 (P-256)"}},
			},
		},
	}
	var out bytes.Buffer
	if err := WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"DTLS 1.2 and older: ECDHE curves", "DTLS 1.2 and older: DHE prime sizes", "\n  DTLS 1.2\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	for _, unwanted := range []string{"TLS 1.3 groups", "\n  TLS 1.", "DTLS 1.3 groups", "\n  DTLS 1.3\n"} {
		if strings.Contains(text, unwanted) {
			t.Errorf("unexpected %q in:\n%s", unwanted, text)
		}
	}
}

// TestHostCryptographyFound checks the merged table: column headings, best
// first (the stacks that can use post-quantum key exchange before those
// that cannot), a library not counted in the answers last, and Go programs
// without TLS left out (the JSON has them; the readable report says
// nothing about them, as they have no TLS to report). The libraries not
// counted are a section of their own near the end, OTHER CRYPTOGRAPHY
// LIBRARIES, best first by the policy's verdict. A library inside a Java archive is named with its part
// ("bcprov", also from "org.bouncycastle:bcpkix-jdk18on"), with what the
// part is; Bouncy Castle's TLS part is a TLS stack, in the table, not
// among the others. WHAT WAS SEARCHED comes
// straight after the summary lines, and the other findings near the end.
// It also checks that a Linux machine's locally added roots are not said
// to come from group policy.
func TestHostCryptographyFound(t *testing.T) {
	report := &machinereport.Report{
		Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
		Libraries: []softwarereport.Library{
			{Name: "OpenSSL", UpstreamVersion: "3.5.9", Path: "/usr/lib/libcrypto.so.3"},
			{Name: "Libgcrypt", UpstreamVersion: "1.11.0", Path: "/usr/lib/libgcrypt.so.20", Capabilities: []string{"ML-KEM"}}},
		GoPrograms: []goreport.Program{{Path: "/usr/bin/quiet", GoVersion: "go1.27.4"}},
		JavaLibraries: []javareport.Library{
			{Name: "Bouncy Castle", Artifact: "bcprov", Version: "1.80", Archive: "/usr/share/java/bcprov-1.80.jar"},
			{Name: "Bouncy Castle", Artifact: "org.bouncycastle:bcpkix-jdk18on", Version: "1.80", Archive: "/opt/app/bcpkix.jar"},
			{Name: "Bouncy Castle", Artifact: "bctls", Version: "1.87", Archive: "/opt/app/shop.war", Inside: "WEB-INF/lib/bctls.jar",
				FoundInFile: []string{catalogue.ArchiveTLS, "X25519MLKEM768", catalogue.ArchiveHybridFirst}}},
		PQReadiness: &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, machinereport.ReadyPartly, machinereport.AnswerSSH, machinereport.ReadyNone), Parts: []machinereport.PQPart{
			{Protocol: machinereport.AnswerTLS, What: "OpenSSL 3.5.9", Path: "/usr/lib/libcrypto.so.3", PostQuantum: machinereport.ReadyYes, Why: "has ML-KEM"},
			{Protocol: machinereport.AnswerTLS, What: "Bouncy Castle TLS 1.87 (bctls)", Path: "/opt/app/shop.war!WEB-INF/lib/bctls.jar", PostQuantum: machinereport.ReadyYes, Why: "offers X25519MLKEM768 first by default"},
			{Protocol: machinereport.AnswerTLS, What: "Java 17.0.19", Path: "/usr/lib/jvm/java-17", PostQuantum: machinereport.ReadyNo, Why: "X25519MLKEM768 is not in this Java's TLS code"}}},
		TrustStores: []trustreport.Store{{Kind: "system", Path: "/etc/ssl/certs/ca-certificates.crt", AddedLocally: 1,
			Roots: []trustreport.Root{{Subject: "CN=Our Root", Source: trustreport.SourceAddedLocally, SHA256Fingerprint: "ours", AddedFrom: "/usr/local/share/ca-certificates",
				PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 4096}}}}},
		DiskSearch: &machinereport.DiskSearch{},
		Running:    &machinereport.RunningPrograms{Complete: true},
		Problems:   []string{}}
	compliant := func(part, item string) [4]string { return [4]string{part, item, "compliant"} }
	report.Verdicts = judged(
		compliant(softwarereport.PartLibrary, "/usr/lib/libcrypto.so.3"),
		compliant(softwarereport.PartLibrary, "/usr/lib/libgcrypt.so.20"),
		compliant(javareport.PartJavaLibrary, javareport.LibraryItem(report.JavaLibraries[0])),
		compliant(javareport.PartJavaLibrary, javareport.LibraryItem(report.JavaLibraries[2])),
		[4]string{trustreport.PartTrustedRoot, "ours", "compliant-not-preferred"})
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	order := []string{"Policy:", "PQ readiness:", "WHAT WAS SEARCHED", "Searched:", headed("TLS"), "SOFTWARE", "NAME", "POST-QUANTUM", "IN USE BY",
		"OpenSSL 3.5.9", "Bouncy Castle TLS 1.87 (bctls)", "compliant", "/opt/app/shop.war!WEB-INF/lib/bctls.jar", "Java 17.0.19",
		"Locally added root certificates", "CN=Our Root", "/usr/local/share/ca-certificates", "/etc/ssl/certs/ca-certificates.crt",
		headed("OTHER CRYPTOGRAPHY LIBRARIES") + "\n  This section lists the cryptography libraries that do not count towards the PQ readiness answers. They either supply algorithms to other software, or are used only for their cryptography and not for TLS or SSH.\n", "NAME", "PURPOSE", "PQ ALGORITHMS",
		"Libgcrypt 1.11.0", "cryptography for GnuPG", "ML-KEM", "compliant",
		"Bouncy Castle 1.80 (bcprov)", "Bouncy Castle's algorithms", "none found", "/usr/share/java/bcprov-1.80.jar", "compliant",
		"Bouncy Castle 1.80 (bcpkix)", "certificates and signed messages, using bcprov's algorithms", "not assessed",
		"PROBLEMS"}
	last := -1
	for _, want := range order {
		at := strings.Index(text[last+1:], want)
		if at < 0 {
			t.Fatalf("missing %q (in this order) in:\n%s", want, text)
		}
		last += 1 + at
	}
	for _, unwanted := range []string{"/usr/bin/quiet", "group policy", "CRYPTOGRAPHIC LIBRARIES", "GO PROGRAMS", "POST-QUANTUM READINESS"} {
		if strings.Contains(text, unwanted) {
			t.Errorf("%q should not be in:\n%s", unwanted, text)
		}
	}
	// Bouncy Castle's TLS part is counted, so it is not repeated among the
	// other libraries.
	if strings.Count(text, "shop.war!WEB-INF/lib/bctls.jar") != 1 {
		t.Errorf("bctls should be listed once, in the TLS software:\n%s", text)
	}
}

// TestHostFindingsInTable checks that what the findings say about a
// library or program is in the COMPLIANCE column of TLS AND SSH SOFTWARE
// instead (the policy's reason where it says more than "no post-quantum key
// exchange", and what else the program allows), and that the findings
// section at the end keeps only what no section shows with its verdict
// (an SSH host key is shown under SERVER SETTINGS).
func TestHostFindingsInTable(t *testing.T) {
	java := javareport.Installation{Path: "/usr/lib/jvm/java-17", Version: "17.0.19",
		Checks: []settingreport.Check{
			{Name: "SHA-1 handshake signatures", Status: "allowed"},
			{Name: "TLS 1.0", Status: "disabled"}}}
	library := softwarereport.Library{Name: "OpenSSL", UpstreamVersion: "1.1.1n", Path: "/usr/lib/libcrypto.so.1.1"}
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01"},
		Libraries: []softwarereport.Library{library}, Java: []javareport.Installation{java},
		PQReadiness: &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, machinereport.ReadyNo), Parts: []machinereport.PQPart{
			{Protocol: machinereport.AnswerTLS, What: "OpenSSL 1.1.1n", Path: library.Path, PostQuantum: machinereport.ReadyNo, Why: "no ML-KEM before OpenSSL 3.5"},
			{Protocol: machinereport.AnswerTLS, What: "Java 17.0.19", Path: java.Path, PostQuantum: machinereport.ReadyNo, Why: "X25519MLKEM768 is not in this Java's TLS code"}}},
		Verdicts: judgedWith([]string{
			softwarereport.LibraryItem(library) + " (OpenSSL-1.1: end of life; no post-quantum algorithms)",
			javareport.InstallationItem(java) + " (Java-9-to-23: no post-quantum key establishment): allows SHA-1 handshake signatures (SHA-1: deprecated)",
			"SSH server host key /etc/ssh/ssh_host_rsa_key: RSA 2048 (RSA, RSA-2048: quantum-vulnerable)",
			"Something new: shown nowhere else"},
			[4]string{softwarereport.PartLibrary, library.Path, "non-compliant", "OpenSSL-1.1: end of life; no post-quantum algorithms"},
			[4]string{javareport.PartJava, java.Path, "non-compliant", "Java-9-to-23: no post-quantum key establishment"},
			[4]string{javareport.PartJavaCheck, settingreport.CheckItem(java.Path, "SHA-1 handshake signatures"), "non-compliant"}),
		Problems: []string{}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"OTHER NON-COMPLIANT FINDINGS",
		"* Something new: shown nowhere else",
		"non-compliant (end of life; no post-quantum algorithms)",
		"non-compliant; also allowed (non-compliant): SHA-1 handshake signatures",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "* Library: OpenSSL") || strings.Contains(text, "* Java 17") || strings.Contains(text, "* SSH server host key") {
		t.Errorf("a table item is still among the findings:\n%s", text)
	}
}

// TestHostTrustStoresOneRowPerRoot checks that a root added locally to two
// stores is one row naming both, and that each store is one row of the
// stores table.
func TestHostTrustStoresOneRowPerRoot(t *testing.T) {
	ours := trustreport.Root{Subject: "CN=Our Root", SHA256Fingerprint: "ab12", Source: trustreport.SourceAddedLocally,
		AddedFrom: "/usr/local/share/ca-certificates", PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 4096}}
	report := &machinereport.Report{Machine: machinereport.Machine{OS: "linux"}, Problems: []string{},
		Verdicts: judged([4]string{trustreport.PartTrustedRoot, "ab12", "compliant-not-preferred", "RSA, RSA-4096: no post-quantum root CA exists yet"}),
		TrustStores: []trustreport.Store{
			{Kind: "system", Path: "/etc/ssl/certs/ca-certificates.crt", AddedLocally: 1, Roots: []trustreport.Root{ours},
				AlsoAt: []string{"/usr/lib/ssl/cert.pem", "/opt/app/ca.pem"}, Links: []string{"/usr/lib/ssl/cert.pem"}},
			{Kind: "Java cacerts", Path: "/etc/ssl/certs/java/cacerts", AddedLocally: 1, Roots: []trustreport.Root{ours}, Note: "Java's own list"},
			{Kind: "application CA bundle", Path: "/opt/b.pem", Note: "found by the disk search"},
			{Kind: "application CA bundle", Path: "/opt/c.pem", Note: "Java's own list"}}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.Count(text, "CN=Our Root") != 1 {
		t.Errorf("the root should be one row:\n%s", text)
	}
	for _, want := range []string{"/etc/ssl/certs/ca-certificates.crt, /etc/ssl/certs/java/cacerts", "1 (1 added locally)",
		"RSA 4096 bits", "compliant (not preferred)", "LINKED FROM", "IDENTICAL COPIES", "/usr/lib/ssl/cert.pem  /opt/app/ca.pem",
		"Java cacerts (note 1)", "application CA bundle (note 2)", "application CA bundle (note 1)",
		"Note 1: Java's own list.", "Note 2: Found by the disk search."} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "no post-quantum root CA exists yet") {
		t.Errorf("a sound root's reason should not be repeated:\n%s", text)
	}
}

// TestHostTrustStoreDifferences checks that what used to be a note per
// store is in the tables: the count of roots a store trusts that the
// system's does not, and the Java stores a root added locally is missing
// from, each with one line saying what the column means. A machine
// without either gets neither column nor line.
func TestHostTrustStoreDifferences(t *testing.T) {
	ours := trustreport.Root{Subject: "CN=Our Root", SHA256Fingerprint: "ab12", Source: trustreport.SourceAddedLocally,
		AddedFrom: "/usr/local/share/ca-certificates/our.crt", PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 4096}}
	report := &machinereport.Report{Machine: machinereport.Machine{OS: "linux"}, Problems: []string{},
		TrustStores: []trustreport.Store{
			{Kind: "system", Path: "/etc/ssl/certs/ca-certificates.crt", AddedLocally: 1, Roots: []trustreport.Root{ours}},
			{Kind: "Java cacerts", Path: "/opt/java/lib/security/cacerts", NotInSystemStore: 62,
				MissingAddedLocally: []trustreport.MissingRoot{{Subject: "CN=Our Root", SHA256Fingerprint: "ab12", AddedIn: ours.AddedFrom}}}}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"NOT IN SYSTEM STORE", "  62\n", "The NOT IN SYSTEM STORE column counts the roots in a store that the system store (/etc/ssl/certs/ca-certificates.crt) does not trust.",
		"NOT IN JAVA STORES", "/etc/ssl/certs/ca-certificates.crt  /opt/java/lib/security/cacerts",
		"The NOT IN JAVA STORES column lists the Java trust stores that do not have the root."} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "NOTES") {
		t.Errorf("these should not be notes:\n%s", text)
	}

	report.TrustStores[1].NotInSystemStore, report.TrustStores[1].MissingAddedLocally = 0, nil
	out.Reset()
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	if text := out.String(); strings.Contains(text, "NOT IN JAVA STORES") || strings.Contains(text, "NOT IN SYSTEM STORE column") {
		t.Errorf("nothing to say, but:\n%s", text)
	}
}

// TestHostJavaTables checks that each Java installation has a list of its own, best
// first, with its post-quantum answer, the policy's verdict and the weaknesses
// it allows that the policy refuses, and that the known weaknesses have no table
// of their own. "Follows system crypto policy" is shown only on a machine with a system crypto policy.
func TestHostJavaTables(t *testing.T) {
	checks := func(rsa string) []settingreport.Check {
		return []settingreport.Check{{Name: "TLS 1.0", Status: "disabled"},
			{Name: "RSA key transport", Status: rsa}}
	}
	report := &machinereport.Report{Problems: []string{}, Java: []javareport.Installation{
		{Path: "/usr/lib/jvm/java-11", Version: "11.0.20", Providers: []string{"SUN", "SunEC"}, Checks: checks("allowed"),
			FollowsCryptoPolicy: scalar.Unknown},
		{Path: "/usr/lib/jvm/java-27", Version: "27.0.1", Checks: checks("disabled"),
			FollowsCryptoPolicy: scalar.Unknown}},
		Verdicts: judged(
			[4]string{javareport.PartJava, "/usr/lib/jvm/java-11", "non-compliant", "Java-9-to-23: no post-quantum key establishment"},
			[4]string{javareport.PartJavaCheck, settingreport.CheckItem("/usr/lib/jvm/java-11", "RSA key transport"), "non-compliant"},
			[4]string{javareport.PartJava, "/usr/lib/jvm/java-27", "compliant"}),
		PQReadiness: &machinereport.PQReadiness{Parts: []machinereport.PQPart{
			{Protocol: machinereport.AnswerTLS, What: "Java 11.0.20", Path: "/usr/lib/jvm/java-11", PostQuantum: machinereport.ReadyNo, Why: "X25519MLKEM768 is not in this Java's TLS code"},
			{Protocol: machinereport.AnswerTLS, What: "Java 27.0.1", Path: "/usr/lib/jvm/java-27", PostQuantum: machinereport.ReadyYes, Why: "TLS offers ML-KEM"}}}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"\n    Java 11.0.20\n", "\n    Java 27.0.1\n",
		"Post-quantum key establishment:  not ready\n", "Post-quantum key establishment:  ready\n",
		"Reason:                          X25519MLKEM768 is not in this Java's TLS code\n",
		"Policy compliance:               non-compliant\n", "Policy compliance:               compliant\n",
		"Also allowed (non-compliant):    RSA key transport\n",
		"Security providers:              SUN, SunEC\n", "Trust store:                     (none)\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "WEAKNESS") {
		t.Errorf("the known weaknesses table is in the JSON report only:\n%s", text)
	}
	// Best first: the Java whose TLS can use ML-KEM before the one that
	// cannot, although it was found second.
	if strings.Index(text, "\n    Java 27.0.1\n") > strings.Index(text, "\n    Java 11.0.20\n") {
		t.Errorf("Java 27 should come first:\n%s", text)
	}
	if strings.Contains(text, "CRYPTO POLICY") || strings.Contains(text, "Follows system crypto policy") {
		t.Errorf("no system crypto policy here, but:\n%s", text)
	}

	report.Java[0].FollowsCryptoPolicy, report.Java[0].CryptoPolicyHow = scalar.Yes, "java.security"
	out.Reset()
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	if text := out.String(); !strings.Contains(text, "Follows system crypto policy:") || !strings.Contains(text, "yes, through java.security") {
		t.Errorf("the system crypto policy column is missing:\n%s", text)
	}
}

// TestPolicyOrder checks the order within one answer: the policy's best
// verdict first, "not assessed" last.
func TestPolicyOrder(t *testing.T) {
	cells := []string{notAssessed(""), classText(policy.NonCompliant, "end of life"), classText(policy.NotCovered, ""),
		classText(policy.NotPreferred, "a reason"), classText(policy.Compliant, ""), classText(policy.NonCompliant, "") + "; also allowed (non-compliant): SHA-1"}
	for i, want := range []int{4, 2, 3, 1, 0, 2} {
		if got := policyOrder(cells[i]); got != want {
			t.Errorf("%q: got %d, want %d", cells[i], got, want)
		}
	}
}

// TestQuantumNoteNotShown checks that the explanation of
// "quantum-vulnerable" is left out of the readable report's NOTES, while
// the other notes stay (the JSON report keeps it: it is not changed here).
func TestQuantumNoteNotShown(t *testing.T) {
	report := &machinereport.Report{Problems: []string{}, Notes: []string{"a note", policy.QuantumNote}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	if text := out.String(); !strings.Contains(text, "* A note.") || strings.Contains(text, "Shor") {
		t.Errorf("NOTES should hold the note only:\n%s", text)
	}
	if len(report.Notes) != 2 {
		t.Errorf("the report's own notes were changed: %q", report.Notes)
	}
}

// TestHostNotFromPackage checks that a file no package owns is said so in
// its PATH cell, with one line under the table explaining it, instead of
// a note each.
func TestHostNotFromPackage(t *testing.T) {
	report := &machinereport.Report{Problems: []string{},
		Libraries: []softwarereport.Library{
			{Name: "OpenSSL", UpstreamVersion: "3.1.4", Path: "/opt/app/libcrypto.so.3", NotFromPackage: true},
			{Name: "Libgcrypt", UpstreamVersion: "1.11.0", Path: "/usr/lib/libgcrypt.so.20"}},
		Java: []javareport.Installation{{Path: "/opt/soapui/jre", Version: "16.0.2", NotFromPackage: true}},
		PQReadiness: &machinereport.PQReadiness{Parts: []machinereport.PQPart{
			{Protocol: machinereport.AnswerTLS, What: "OpenSSL 3.1.4", Path: "/opt/app/libcrypto.so.3", PostQuantum: machinereport.ReadyNo},
			{Protocol: machinereport.AnswerTLS, What: "Java 16.0.2", Path: "/opt/soapui/jre", PostQuantum: machinereport.ReadyNo}}}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"/opt/app/libcrypto.so.3 (not from a package)", "/opt/soapui/jre (not from a package)",
		"\"(not from a package)\" after a path means that the system's package manager did not install the file, which means that system updates will not change it."} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "libgcrypt.so.20 (not from a package)") || strings.Count(text, "after a path means") != 1 {
		t.Errorf("only the files no package owns are marked, and explained once:\n%s", text)
	}
}

// TestFindingsBeforeDetail checks that Oracle Net and PPTP reports put
// their findings before the detail section, as every report does.
func TestFindingsBeforeDetail(t *testing.T) {
	for _, report := range []*netreport.Service{
		{Oracle: &oraclereport.Report{ListenerDetected: true}},
		{PPTP: &pptpreport.Report{ServerDetected: true}},
	} {
		var out bytes.Buffer
		_ = WriteText(list.All(), &out, report)
		text := out.String()
		findings := strings.Index(text, "NON-COMPLIANT FINDINGS")
		detail := max(strings.Index(text, "ORACLE NET LISTENER"), strings.Index(text, "PPTP VPN SERVER"))
		if findings < 0 || findings > detail {
			t.Errorf("the findings are not before the detail:\n%s", text)
		}
	}
}

// TestWriteTextVNC checks a VNC report: one set of summary lines and
// findings covering both the security types and the TLS, no "VNC" in the
// headings, and the security types before the TLS sections.
func TestWriteTextVNC(t *testing.T) {
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (elliptic curve + ML-KEM)", Primitives: []string{"X25519", "ML-KEM-768"}}
	tls := &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
		Problems:         []string{},
	}
	tls.KeyEstablishment.TLS13Groups = []tlsreport.GroupReport{hybrid}
	report := &netreport.Service{
		Target:       netreport.Target{Host: "desk.test", Port: 5900, IPAddress: "192.0.2.1"},
		Protocol:     vnc.Name,
		ProtocolName: "VNC",
		TLS:          tls,
		VNC: &vncreport.Report{
			ProtocolVersion: "3.8",
			SecurityTypes: []vncreport.TypeReport{
				{ID: 19, Name: "VeNCrypt"},
				{ID: 262, Name: "VeNCrypt X509Plain", Subtype: true},
				{ID: 2, Name: "VNC password"},
			},
			Problems: []string{},
		},
	}
	tlsVerdicts := judged([4]string{tlsreport.PartTLS13Group, "X25519MLKEM768", "compliant", ""})
	tlsVerdicts.NonCompliant = judgement.PlainFindings("Certificate key: RSA 2048 bits (RSA: quantum-vulnerable)")
	vncVerdicts := judged([4]string{vncreport.PartSecurityType, "VNC password", "non-compliant", "VNC-no-encryption: the session is not encrypted"})
	vncVerdicts.NonCompliant = judgement.PlainFindings("Security type: VNC password (the session is not encrypted)")
	report.Verdicts = &judgement.Verdicts{Subjects: map[string]*judgement.Report{"tls": tlsVerdicts, "vnc": vncVerdicts}}
	var out bytes.Buffer
	if err := WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"VNC protocol version:  RFB 3.8",
		// The password type is a classical way in, so not "PQ only".
		"Key establishment:  PQ with fallback (X25519MLKEM768; also accepts classical key establishment)",
		"* Security type: VNC password",
		"* Certificate key: RSA 2048 bits",
		"SECURITY TYPES",
		"VeNCrypt X509Plain  see the TLS sections below",
		"RSA key transport  not tested",
		"A VNC scan does not test signature schemes.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output is missing %q\n--- output ---\n%s", want, text)
		}
	}
	if strings.Contains(text, "KEY SIZE") {
		t.Errorf("a column for key sizes, and no type has a key:\n%s", text)
	}
	if strings.Count(text, "Key establishment:") != 1 || strings.Count(text, "NON-COMPLIANT FINDINGS") != 1 {
		t.Errorf("expected one set of summary lines and findings:\n%s", text)
	}
	if strings.Contains(text, "VNC NOTES") || strings.Contains(text, "VNC PROBLEMS") || strings.Contains(text, "VNC: ") {
		t.Errorf("a heading still names VNC:\n%s", text)
	}
	if strings.Index(text, "SECURITY TYPES") > strings.Index(text, "PROTOCOL VERSIONS") {
		t.Errorf("the security types should come before the TLS sections:\n%s", text)
	}
}

func TestHostCertificateAndKeyFiles(t *testing.T) {
	key := &certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01"},
		CertificateFiles: []certreport.CertificateFile{
			{Path: "/etc/app/server.crt", Owner: "machine", Format: "PEM", Subject: "CN=app.example,O=Example", PublicKey: key,
				SignatureAlgorithm: "SHA256-RSA", SHA256Fingerprint: "cert",
				NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), PrivateKey: "/etc/app/server.key"},
		},
		KeyFiles: []certreport.KeyFile{{Path: "/home/alice/.ssh/id_rsa", Owner: "user alice", Format: "OpenSSH", Algorithm: "RSA",
			Bits: 3072, Encrypted: scalar.Yes}},
		FilesLeftOut: []certreport.FilesLeftOut{{Reason: "In test and example folders", Files: 12}},
		Verdicts: judgedWith([]string{"Certificate file /etc/app/server.crt (app.example): key RSA 2048 bits, signature RSA with SHA-256 (quantum-vulnerable)"},
			[4]string{certreport.PartCertificateFileKey, "cert", "non-compliant", "RSA, RSA-2048: quantum-vulnerable"},
			[4]string{certreport.PartCertificateFileSig, "cert", "non-compliant", "RSA, PKCS1-v1.5, SHA-256: quantum-vulnerable"},
			[4]string{certreport.PartKeyFile, certreport.KeyFileItem("/home/alice/.ssh/id_rsa", "RSA 3072 bits"), "non-compliant", "RSA, RSA-3072: quantum-vulnerable"}),
		Problems: []string{}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"CERTIFICATE FILES", "app.example", "/etc/app/server.key", "2030-01-01",
		"PRIVATE KEY FILES", "/home/alice/.ssh/id_rsa", "user alice", "RSA 3072 bits",
		"FILES  REASON", "In test and example folders", "not an authority"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "OTHER NON-COMPLIANT FINDINGS") {
		t.Error("the certificate file's finding is repeated among the other findings")
	}
}
