package output

// These tests check the text form of client reports (listening mode).

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/policyinfo"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// baseClientReport is the part of a client report every test shares.
func baseClientReport() *netreport.Client {
	return &netreport.Client{
		ListeningOn:       "127.0.0.1:8443",
		Client:            netreport.ClientAddress{IPAddress: "192.0.2.7", Port: 50000},
		ProtocolDetection: "TLS, recognised from the client's first message",
		ConnectedAt:       time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		Problems:          []string{},
		Verdicts:          &judgement.Verdicts{Policy: &policyinfo.Info{Name: "Test policy", Source: "built-in"}},
	}
}

func TestWriteClientTextTLS(t *testing.T) {
	report := baseClientReport()
	report.Protocol = "tls"
	report.TLS = &tlsreport.ClientReport{
		ServerNameRequested: "www.example.test",
		ALPNProtocols:       []string{"h2", "http/1.1"},
		ProtocolVersions:    []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
		CipherSuites:        []tlsreport.CipherSuiteReport{{ID: "0x1301", Name: "TLS_AES_128_GCM_SHA256"}},
		Groups:              []tlsreport.GroupReport{{ID: "0x11EC", Name: "X25519MLKEM768", Type: "hybrid post-quantum (elliptic curve + ML-KEM)", Primitives: []string{"X25519", "ML-KEM-768"}}},
		KeyShares:           []tlsreport.KeyShareReport{{ID: "0x11EC", Name: "X25519MLKEM768", KeyBytes: 1216}},
		SignatureSchemes:    []tlsreport.SchemeReport{{ID: "0x0807", Name: "ed25519"}},
		Signals: []string{"TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00FF): supports secure renegotiation", "renegotiation_info extension: supports secure renegotiation",
			"extended_master_secret: protects against the triple handshake attack", "GREASE: random placeholder values"},
		Extensions: []string{"server_name (0)", "key_share (51)"},
		Notes:      []string{"A note."},
		Problems:   []string{},
	}
	verdicts := judged([4]string{tlsreport.PartVersion, "TLS 1.3", "compliant", ""})
	verdicts.NonCompliant = judgement.PlainFindings("Cipher suite: TLS_RSA_WITH_RC4_128_MD5 (RC4: broken)")
	report.Verdicts.Subjects = map[string]*judgement.Report{"tls": verdicts}

	var text bytes.Buffer
	if err := WriteClientText(list.All(), &text, report); err != nil {
		t.Fatal(err)
	}
	output := text.String()
	for _, want := range []string{
		"HORDWISE CLIENT REPORT",
		"Client:         192.0.2.7\n",
		"Client's port:  50000 (temporary, and usually different for each connection)",
		"Listening on:   127.0.0.1 port 8443",
		"www.example.test",
		"h2, http/1.1",
		"TLS_RSA_WITH_RC4_128_MD5",
		"X25519MLKEM768",
		"1216 bytes",
		"ed25519",
		"GREASE",
		"  server_name  0   The name of the server that the client wants to reach.",
		"A server can follow that order or use its own.",
		"Key establishment:  PQ only (X25519MLKEM768)",
		"Authentication:     Classical (accepts only classical certificates from a server)",
		"PQ readiness:       Ready",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("output lacks %q:\n%s", want, output)
		}
	}
	// Session features are left out, as they are of a service's report.
	for _, feature := range []string{"renegotiation", "extended_master_secret"} {
		if strings.Contains(output, feature) {
			t.Errorf("the report shows %q", feature)
		}
	}
	// The client sent no separate list for certificates, so its one list needs no
	// heading. With a second list, each has one.
	headings := []string{"For the server's signature on the connection", "For the signatures in certificates"}
	for _, heading := range headings {
		if strings.Contains(output, heading) {
			t.Errorf("a heading over the only list: %q", heading)
		}
	}
	report.TLS.CertificateSignatureSchemes = []tlsreport.SchemeReport{{ID: "0x0401", Name: "rsa_pkcs1_sha256"}}
	text.Reset()
	if err := WriteClientText(list.All(), &text, report); err != nil {
		t.Fatal(err)
	}
	for _, heading := range headings {
		if !strings.Contains(text.String(), heading) {
			t.Errorf("no heading %q", heading)
		}
	}
}

func TestWriteClientTextSSHAndFailure(t *testing.T) {
	report := baseClientReport()
	report.Protocol = "ssh"
	report.SSH = &sshreport.ClientReport{
		ClientBanner:      "SSH-2.0-OpenSSH_10.0",
		KeyEstablishment:  []sshreport.AlgorithmReport{{Name: "mlkem768x25519-sha256"}},
		HostKeyAlgorithms: []sshreport.AlgorithmReport{{Name: "ssh-ed25519"}},
		Encryption:        []sshreport.AlgorithmReport{{Name: "aes256-gcm@openssh.com"}},
		MAC:               []sshreport.AlgorithmReport{{Name: "hmac-sha2-256"}},
		// The second is unknown.
		ExtensionMarkers: []sshreport.AlgorithmReport{{Name: "kex-strict-c-v00@openssh.com", Description: "strict kex"}, {Name: "new@example.test", Description: "something new"}},
		Problems:         []string{},
	}
	var text bytes.Buffer
	_ = WriteClientText(list.All(), &text, report)
	for _, want := range []string{"SSH-2.0-OpenSSH_10.0", "mlkem768x25519-sha256", "HOST KEY ALGORITHMS", "kex-strict-c-v00@openssh.com", "which protects against the Terrapin", "something new"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("SSH output lacks %q", want)
		}
	}

	// Key establishment, encryption, integrity and the host keys each say what order they are in.
	if n := strings.Count(text.String(), "The connection uses the first one that the server also supports."); n != 4 {
		t.Errorf("%d lists say that they are in the client's order, want 4:\n%s", n, text.String())
	}

	// A STARTTLS client shows the conversation before TLS.
	mail := baseClientReport()
	mail.Protocol, mail.StartTLS = "tls", "smtp"
	mail.StartTLSTranscript = []string{"server: 220 hordwise ESMTP ready", "client: EHLO laptop.test"}
	mail.TLS = &tlsreport.ClientReport{}
	text.Reset()
	_ = WriteClientText(list.All(), &text, mail)
	for _, want := range []string{"TLS (after SMTP STARTTLS)", "CONVERSATION BEFORE TLS (SMTP)", "client: EHLO laptop.test"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("STARTTLS output lacks %q", want)
		}
	}

	// A client that could not be read shows its problem.
	failed := baseClientReport()
	failed.Problems = []string{"the client sent something that is neither TLS nor SSH"}
	text.Reset()
	_ = WriteClientText(list.All(), &text, failed)
	if !strings.Contains(text.String(), "neither TLS nor SSH") || !strings.Contains(text.String(), "Protocol:       (none)") {
		t.Errorf("failure output:\n%s", text.String())
	}
}

func TestWriteClientTextIKE(t *testing.T) {
	report := baseClientReport()
	report.Protocol = "ike"
	report.IKE = &ikereport.ClientReport{
		Version: "IKEv2",
		Proposals: []ikereport.ClientProposal{{
			Number:           1,
			Encryption:       []ikereport.AlgorithmReport{{Name: "AES-GCM-16 (256-bit key)"}},
			KeyEstablishment: []ikereport.AlgorithmReport{{Name: "Curve25519"}},
			AdditionalKeyEstablishmentMethods: []ikereport.AdditionalKeyEstablishment{{Round: 1, Optional: true,
				Algorithms: []ikereport.AlgorithmReport{{Name: "ML-KEM-768"}}}},
		}},
		KeyEstablishmentSent:  &ikereport.AlgorithmReport{Name: "Curve25519"},
		KeyEstablishmentBytes: 32,
		Features:              []string{"IKE fragmentation (RFC 7383)"},
		VendorIDs:             []string{"strongSwan (882fe56d6fd20dbc2251613b2ebe5beb)"},
		Problems:              []string{},
	}
	report.Verdicts = &judgement.Verdicts{Subjects: map[string]*judgement.Report{"ike": judged(
		[4]string{ikereport.PartProposalEncryption, ikereport.ProposalItem(1, "AES-GCM-16 (256-bit key)"), "compliant", ""})}}
	var text bytes.Buffer
	_ = WriteClientText(list.All(), &text, report)
	for _, want := range []string{"IKE version:", "IKEv2", "Key sent in advance:", "Curve25519, 32 bytes", "PROPOSALS", "Proposal 1", "AES-GCM-16 (256-bit key)",
		"Additional key establishment 1 (optional)", "ML-KEM-768", "IKE fragmentation", "strongSwan  882fe56d6fd20dbc2251613b2ebe5beb"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("IKE output lacks %q:\n%s", want, text.String())
		}
	}

	v1 := baseClientReport()
	v1.Protocol = "ike"
	v1.IKE = &ikereport.ClientReport{Version: "IKEv1", IKEv1Mode: "Main Mode",
		IKEv1Transforms: []string{"AES-CBC 256-bit, SHA2-256, pre-shared key, MODP-2048"}, Problems: []string{},
		VendorIDs: []string{"dead peer detection (RFC 3706) (afcad71368a1f1c96b8696fc77570100)", "0102"}}
	v1.Verdicts = &judgement.Verdicts{Subjects: map[string]*judgement.Report{"ike": judged([4]string{ikereport.PartIKEv1, ikereport.IKEv1Item, "non-compliant", ""})}}
	text.Reset()
	_ = WriteClientText(list.All(), &text, v1)
	for _, want := range []string{"Main Mode [non-compliant]", "IKEv1 TRANSFORMS", "AES-CBC 256-bit  SHA2-256  pre-shared key  MODP-2048",
		"dead peer detection (RFC 3706)  afcad71368a1f1c96b8696fc77570100", "not known                       0102"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("IKEv1 output lacks %q:\n%s", want, text.String())
		}
	}
	// IKEv1 announces its features with vendor IDs, and its transforms show how the
	// client authenticates.
	for _, wrong := range []string{"FEATURES ANNOUNCED", "how it authenticates", "How the client authenticates"} {
		if strings.Contains(text.String(), wrong) {
			t.Errorf("IKEv1 output has %q:\n%s", wrong, text.String())
		}
	}
}

// TestUnreadClient: a client that could not be read still has the three answers, with
// a short reason, and its problem is told once in full.
func TestUnreadClient(t *testing.T) {
	report := baseClientReport()
	report.Problems = []string{"the client left without sending anything"}
	var text bytes.Buffer
	if err := WriteClientText(list.All(), &text, report); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Key establishment:  Unknown (the client sent nothing)\n", "Authentication:     Unknown\n", "PQ readiness:       Unknown\n"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("no %q in:\n%s", want, text.String())
		}
	}
	if got := strings.Count(text.String(), "he client left without sending anything"); got != 1 {
		t.Errorf("the problem is told %d times", got)
	}
}

// TestWhereAClientConnected: only a port that is likely to be temporary is called so,
// and an address is worded as elsewhere.
func TestWhereAClientConnected(t *testing.T) {
	report := baseClientReport()
	for port, temporary := range map[scalar.Port]bool{500: false, 4500: false, 10000: true, 50478: true} {
		report.Client.Port = port
		if got := clientPort(report); strings.Contains(got, "temporary") != temporary || !strings.HasPrefix(got, port.String()) {
			t.Errorf("port %v: %q", port, got)
		}
	}
	for address, want := range map[string]string{
		"127.0.0.1:8443": "127.0.0.1 port 8443", "[::1]:22": "::1 port 22", "[::]:8443": "port 8443 on all addresses",
		"0.0.0.0:500": "port 500 on all addresses", "elsewhere": "elsewhere", "": "",
	} {
		if got := listeningOn(address); got != want {
			t.Errorf("%q: %q, want %q", address, got, want)
		}
	}
}

// TestOlderClientText: a client without (D)TLS 1.3 is told nothing about key shares,
// which only 1.3 has, and a DTLS report names the versions of DTLS throughout.
func TestOlderClientText(t *testing.T) {
	const scheme = "ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, on any curve)"
	shown := func(shares []tlsreport.KeyShareReport, versions ...string) string {
		tls := &tlsreport.ClientReport{KeyShares: shares, SignatureSchemes: []tlsreport.SchemeReport{{Name: scheme, ID: "0x0403", Primitives: []string{"ECDSA", "SHA-256"}}}}
		for _, version := range versions {
			tls.ProtocolVersions = append(tls.ProtocolVersions, tlsreport.VersionReport{Version: version})
		}
		var text bytes.Buffer
		if err := WriteClientText(list.All(), &text, &netreport.Client{TLS: tls}); err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(text.String()), " ")
	}
	const heading, sent, none = "Key shares sent", "sent a public key in advance for each", "did not send a public key in advance"
	share := []tlsreport.KeyShareReport{{Name: "x25519", ID: "0x001D", KeyBytes: 32}}
	for name, test := range map[string]struct {
		page        string
		has, hasNot []string
	}{
		"TLS 1.2":               {shown(nil, "TLS 1.2"), []string{"(TLS 1.2: ECDSA", "In TLS 1.3, those"}, []string{heading, "DTLS"}},
		"DTLS 1.2":              {shown(nil, "DTLS 1.2"), []string{"(DTLS 1.2: ECDSA", "In DTLS 1.2 and older", "In DTLS 1.3, those"}, []string{heading, " TLS 1.", "(TLS 1."}},
		"TLS 1.3":               {shown(share, "TLS 1.3"), []string{heading, sent, "32 bytes"}, []string{none}},
		"TLS 1.3, sent no keys": {shown(nil, "TLS 1.3"), []string{heading, none}, []string{sent}},
	} {
		for _, want := range test.has {
			if !strings.Contains(test.page, want) {
				t.Errorf("%s: lacks %q:\n%s", name, want, test.page)
			}
		}
		for _, not := range test.hasNot {
			if strings.Contains(test.page, not) {
				t.Errorf("%s: has %q:\n%s", name, not, test.page)
			}
		}
	}
}

// TestWhatTheClientDidNotState: what a client left out of its message is not "none", and
// is not known if the message was not read. On a web page both labels are explained.
func TestWhatTheClientDidNotState(t *testing.T) {
	tls := &tlsreport.ClientReport{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3"}}, ALPNProtocols: []string{"h2", "http/1.1"}}
	shown := func() string {
		var text bytes.Buffer
		if err := WriteClientText(list.All(), &text, &netreport.Client{TLS: tls}); err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(text.String()), " ")
	}
	check := func(want string) {
		t.Helper()
		if got := shown(); !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	check("Host name requested: not stated by the client Application protocols: h2, http/1.1")
	tls.ALPNProtocols = nil
	check("Application protocols: not stated by the client")
	tls.ProtocolVersions = nil
	check("Host name requested: not known Application protocols: not known")

	page := &document{html: true}
	table(page, 0, [][]string{{"Host name requested:", "a.test"}, {"Application protocols:", "h2"}, {"Client:", "b"}})
	if got := page.String(); strings.Count(got, `class="help"`) != 2 || !strings.Contains(got, "Server Name Indication") || !strings.Contains(got, "<code>h2</code> for HTTP/2") {
		t.Errorf("the two labels are not explained:\n%s", got)
	}
}
