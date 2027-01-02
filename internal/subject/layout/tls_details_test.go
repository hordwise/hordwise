package layout

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// lines is a Drawing that writes one line for each thing drawn. Whatever the
// TLS layout does not use is left to the embedded nil interface, as in
// fakeDrawing.
type lines struct {
	subject.Drawing
	text *strings.Builder
}

func newLines() lines { return lines{text: &strings.Builder{}} }

func (l lines) put(what, text string) { fmt.Fprintf(l.text, "%s|%s\n", what, text) }

func (l lines) Section(title, said string)   { l.put("section", title+"|"+said) }
func (l lines) Subheading(title string)      { l.put("part", title) }
func (l lines) Label(_ int, text string)     { l.put("label", text) }
func (l lines) Note(text string)             { l.put("note", text) }
func (l lines) Gap()                         {}
func (l lines) NoteAt(_ int, text string)    { l.put("note", text) }
func (l lines) Table(_ int, rows [][]string) { l.rows(rows) }
func (l lines) VerdictColumn() string        { return "VERDICT" }
func (l lines) YesNo(yes bool) string        { return fmt.Sprint(yes) }
func (l lines) NoneIfEmpty(text string) string {
	if text == "" {
		return "(none)"
	}
	return text
}
func (l lines) NamedTable(_ int, _ []string, rows [][]string) { l.rows(rows) }
func (l lines) VerdictCell(v judgement.Verdict) string        { return "<" + v.Classification + ">" }
func (l lines) VerdictSuffix(v judgement.Verdict) string {
	if v.Classification == "" {
		return ""
	}
	return " <" + v.Classification + ">"
}

func (l lines) NotAssessedSuffix(reason string) string { return " <not assessed: " + reason + ">" }

func (l lines) rows(rows [][]string) {
	for _, row := range rows {
		l.put("row", strings.Join(row, "|"))
	}
}

func TestTLSIdentity(t *testing.T) {
	for _, test := range []struct {
		report *tlsreport.Report
		more   [][]string
		want   string
	}{
		{nil, nil, ""},
		{&tlsreport.Report{}, nil, ""},
		{&tlsreport.Report{ServerNameSent: "a.example"}, nil, "row|Server name sent:|a.example\n"},
		{nil, [][]string{{"Banner:", "hello"}}, "row|Banner:|hello\n"},
	} {
		d := newLines()
		TLSIdentity(d, test.report, test.more)
		if got := d.text.String(); got != test.want {
			t.Errorf("got %q, want %q", got, test.want)
		}
	}
}

// TestDTLSNames: a DTLS report has its own names, and no DTLS 1.3 parts if the
// server has nothing for them.
func TestDTLSNames(t *testing.T) {
	draw := func(version string, change func(*tlsreport.Report)) string {
		report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: version, Supported: true}}}
		if change != nil {
			change(report)
		}
		d := newLines()
		TLSDetails(d, report, nil)
		return d.text.String()
	}
	check := func(name, got string, with, without []string) {
		t.Helper()
		for _, text := range with {
			if !strings.Contains(got, text) {
				t.Errorf("%s: no %q in\n%s", name, text, got)
			}
		}
		for _, text := range without {
			if strings.Contains(got, text) {
				t.Errorf("%s: %q in\n%s", name, text, got)
			}
		}
	}
	check("TLS", draw("TLS 1.2", nil), []string{"part|TLS 1.3 groups", "part|TLS 1.3\n", "part|TLS 1.2 and older: ECDHE curves", "row|TLS 1.2|true|<>",
		"versions of TLS that the scan looked for. Only TLS 1.3 supports", "row|RSA key transport|false|<>"}, []string{"DTLS"})
	check("no answer", draw("TLS 1.1", func(r *tlsreport.Report) {
		r.ProtocolVersions[0].Supported, r.ProtocolVersions[0].Unanswered = false, true
	}), []string{"row|TLS 1.1|no answer|"}, nil)
	check("DTLS 1.2", draw("DTLS 1.2", nil), []string{"part|DTLS 1.2 and older: ECDHE curves", "part|DTLS 1.2\n", "Only DTLS 1.3 supports"}, []string{"|DTLS 1.3", "part|TLS"})
	full := draw("DTLS 1.3", func(r *tlsreport.Report) {
		r.KeyEstablishment.TLS13Groups = []tlsreport.GroupReport{{Name: "x25519"}}
		r.KeyEstablishment.TLS13GroupsPreference = tlsreport.PreferenceClient
		r.KeyEstablishment.TLS12ECDHECurvesPreference = tlsreport.PreferenceServer
		r.KeyEstablishment.TLS12DHEGroups = []tlsreport.DHEGroupReport{{Bits: 2048}}
		r.SignatureSchemes.TLS13 = []tlsreport.SchemeReport{{Name: "ed25519"}}
	})
	check("DTLS 1.3", full, []string{"part|DTLS 1.3 groups\nnote|This server lets the client decide the priority", "part|DTLS 1.3\nrow|ed25519",
		"ECDHE curves\nnote|This server decides the priority", "row|2048 bits|Finite-field Diffie-Hellman|<>"}, nil)
}

// TestNotTrusted: a certificate for another name is said to be so, whatever else is wrong.
func TestNotTrusted(t *testing.T) {
	const unknown, names = "x509: certificate signed by unknown authority", "x509: certificate is valid for a.test, not b.test"
	for _, c := range []struct{ goError, name, want string }{
		{"", "", "no"},
		{unknown, "", "no. It does not lead to a certificate authority that the scanning machine trusts."},
		{unknown, "192.0.2.1", "no. It does not lead to a certificate authority that the scanning machine trusts. It is not issued for 192.0.2.1."},
		{names, "b.test", "no. It is issued for a.test, not b.test."},
		{"x509: cannot validate certificate for 192.0.2.1 because it doesn't contain any IP SANs", "192.0.2.1", "no. It is not issued for 192.0.2.1."},
	} {
		if got := notTrusted(c.goError, c.name, ""); got != c.want {
			t.Errorf("%q, %q: %q, want %q", c.goError, c.name, got, c.want)
		}
	}
}

func TestCertificateDetails(t *testing.T) {
	date := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	key := certinfo.PublicKeyReport{Algorithm: "ECDSA", Curve: "P-256", Bits: 256}
	v := &judgement.Report{}
	v.Add(tlsreport.PartRootKey, "root", judgement.Verdict{Classification: "bad"})
	d := newLines()
	writeCertificate(d, 1, tlsreport.CertificateReport{Subject: "CN=a", Issuer: "CN=i", NotBefore: date, NotAfter: date, PublicKey: key,
		VerificationError: "x509: certificate signed by unknown authority", IssuerMatch: "signature checked",
		Chain: []tlsreport.ChainCertReport{
			{Subject: "CN=known", Issuer: "CN=root", IssuerFingerprint: "aa", PublicKey: key, NotAfter: date, IssuerMatch: tlsreport.IssuerMatchName},
			{Subject: "CN=lost", Issuer: "CN=nowhere", PublicKey: key, NotAfter: date},
			{Subject: "CN=root", Issuer: "CN=root", PublicKey: key, NotAfter: date, FromTrustStore: true, SHA256Fingerprint: "root"},
		}}, v, "This is normal here.")
	got := d.text.String()
	for _, want := range []string{
		"row|Trusted:|no. It does not lead to a certificate authority that the scanning machine trusts. This is normal here.\n",
		"row|Issuer found:|yes, and its signature on this certificate was validated\n",
		"label|Certificate authority 1\nrow|Subject:|CN=known\nrow|Source:|sent by the server\nrow|Expires:|2026-12-23\nrow|Public key:|ECDSA P-256\n",
		"row|Issuer found:|yes, by name and key identifier; its signature on this certificate was not validated\nlabel|Certificate authority 2\n",
		"row|Issuer found:|no. The server did not send it, and it is not in the scanning machine's trust store.\nlabel|Certificate authority 3 (not sent by the server)\n",
		"row|Subject:|CN=root\nrow|Source:|the scanning machine's trust store\nrow|Expires:|2026-12-23\nrow|Public key:|ECDSA P-256 <bad>\n",
		"row|Issuer found:|not applicable (self-signed)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	d = newLines()
	writeCertificate(d, 1, tlsreport.CertificateReport{Subject: "CN=a", Issuer: "CN=a", TrustedBySystem: true}, nil, "")
	got = d.text.String()
	if !strings.Contains(got, "row|Trusted:|yes\n") || !strings.Contains(got, "row|Issuer found:|not applicable (self-signed)\n") ||
		!strings.Contains(got, " <not assessed: self-signed, which does not show who issued the certificate>") || strings.Contains(got, "label|") {
		t.Errorf("self-signed and alone:\n%s", got)
	}
}

func TestWhyNotTrusted(t *testing.T) {
	for goError, want := range map[string]string{
		"x509: certificate signed by unknown authority (possibly because of x)":            "it does not lead to a certificate authority that the scanning machine trusts",
		"x509: certificate has expired or is not yet valid: current time 2026 is after it": "it has expired or is not yet valid",
		"x509: certificate is valid for a.example, not b.example":                          "it is issued for a.example, not b.example",
		"x509: something new": "something new",
		"":                    "",
	} {
		if got := untrustedReason(goError); got != want {
			t.Errorf("%q: %q, want %q", goError, got, want)
		}
	}
	if got := notTrusted("x509: something new", "", "Normal."); got != "no. Something new." || notTrusted("", "", "") != "no" {
		t.Errorf("got %q and %q", got, notTrusted("", "", ""))
	}
	// What is normal of the authority stands beside it, and not after what is said of the name.
	if got := notTrusted("x509: certificate signed by unknown authority", "a.example", "This is normal here."); !strings.HasSuffix(got, "trusts. This is normal here. It is not issued for a.example.") {
		t.Errorf("got %q", got)
	}
	for _, test := range []struct {
		match string
		self  bool
		want  string
	}{{"", true, "not applicable (self-signed)"}, {"", false, "no. The server did not send it, and it is not in the scanning machine's trust store."}, {"x", false, "yes, x"}} {
		if got := issuerFound(test.match, test.self); got != test.want {
			t.Errorf("%q %v: %q", test.match, test.self, got)
		}
	}
}

// A TLS 1.3 suite says nothing of key establishment or authentication, and RSA as
// key establishment is told apart from RSA as a signature.
func TestSuiteTables(t *testing.T) {
	new := tlsreport.CipherSuiteReport{Name: "NEW", ID: "0x1", KeyEstablishment: tlsreport.TLS13KeyEstablishmentLabel, Authentication: tlsreport.TLS13AuthenticationLabel}
	old := tlsreport.CipherSuiteReport{Name: "OLD", ID: "0x2", KeyEstablishment: "RSA", Authentication: "RSA"}
	d := newLines()
	TLSDetails(d, &tlsreport.Report{CipherSuites: []tlsreport.CipherSuiteListing{
		{Version: "TLS 1.3", Suites: []tlsreport.CipherSuiteReport{new}}, {Version: "TLS 1.2", Suites: []tlsreport.CipherSuiteReport{old}},
	}}, nil)
	for _, want := range []string{"row|NEW|0x1|<>\n", "row|OLD|0x2|RSA key transport|RSA|<>\n"} {
		if !strings.Contains(d.text.String(), want) {
			t.Errorf("no %q in\n%s", want, d.text)
		}
	}
	// A client's one table has both kinds.
	if a, b := SuiteKeyEstablishment(new), SuiteAuthentication(new); a != chosenSeparately || b != chosenSeparately {
		t.Errorf("got %q and %q", a, b)
	}
	if got := SuiteKeyEstablishment(tlsreport.CipherSuiteReport{KeyEstablishment: "ECDHE"}); got != "ECDHE" {
		t.Errorf("got %q", got)
	}
}

// "(legacy)" is not shown after a scheme's name; anything else in brackets is.
func TestLegacySchemeName(t *testing.T) {
	d := newLines()
	SchemeTable(d, 0, "TLS", []tlsreport.SchemeReport{{Name: "rsa_pkcs1_sha1 (legacy)", ID: "1"}, {Name: "a (TLS 1.2: b)", ID: "2"}}, nil, "p")
	if got, want := d.text.String(), "row|rsa_pkcs1_sha1|1|<>\nrow|a (TLS 1.2: b)|2|<>\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestSentIn(t *testing.T) {
	for _, c := range []struct{ seen, want string }{
		{"TLS 1.2 handshake, RSA authentication|standard connection (TLS 1.3)", "TLS 1.2 (RSA authentication)|TLS 1.3"},
		{"TLS 1.2 handshake, ECDSA authentication|standard connection (TLS 1.2)", "TLS 1.2 (ECDSA authentication)"},
		{"TLS 1.3 handshake read by Hordwise|standard connection (TLS 1.3)", "TLS 1.3"},
		{"DTLS 1.3 handshake read by Hordwise", "DTLS 1.3"},
		{"QUIC handshake|QUIC handshake for doq", "QUIC (doq)"},
		{"something new", "something new"},
	} {
		if got := strings.Join(sentIn(strings.Split(c.seen, "|")), "|"); got != c.want {
			t.Errorf("%q: %q, want %q", c.seen, got, c.want)
		}
	}
	if got := sentIn(nil); len(got) != 0 {
		t.Errorf("nothing seen gives %q", got)
	}
}

func TestIssuerFoundByName(t *testing.T) {
	for match, want := range map[string]string{
		tlsreport.IssuerMatchName: "yes, by name and key identifier; its signature on this certificate was not validated",
		"":                        "no. The server did not send it, and it is not in the scanning machine's trust store.",
	} {
		if got := issuerFound(match, false); got != want {
			t.Errorf("%q: %q, want %q", match, got, want)
		}
	}
}

// A scan that saw no certificate says nothing of what kind it is.
func TestNoSignatureNoteWithoutACertificate(t *testing.T) {
	for _, c := range []struct {
		name   string
		report tlsreport.Report
		said   bool
	}{
		{"nothing seen", tlsreport.Report{}, false},
		{"a certificate", tlsreport.Report{Certificates: []tlsreport.CertificateReport{{Subject: "CN=a", Issuer: "CN=a"}}}, true},
		{"TLS 1.2 schemes only", tlsreport.Report{SignatureSchemes: tlsreport.SignatureReport{TLS12: []tlsreport.SchemeReport{{Name: "ed25519"}}}}, true},
	} {
		d := newLines()
		TLSDetails(d, &c.report, nil)
		if got := strings.Contains(d.text.String(), "certificate was presented"); got != c.said {
			t.Errorf("%s: said is %v, want %v", c.name, got, c.said)
		}
	}
}

// TestOnlyACertificateSeen: the scans of QUIC and VNC list no signature schemes, and go by the
// certificate that the server sent first, which is its own.
func TestOnlyACertificateSeen(t *testing.T) {
	post := tlsreport.CertificateReport{PublicKey: certinfo.PublicKeyReport{Algorithm: "ML-DSA-65"}}
	classical := tlsreport.CertificateReport{PublicKey: certinfo.PublicKeyReport{Algorithm: "ECDSA", Curve: "P-256"}}
	for name, c := range map[string]struct {
		sent []tlsreport.CertificateReport
		want string
	}{
		"post-quantum": {[]tlsreport.CertificateReport{post}, "A post-quantum certificate was presented."},
		"classical":    {[]tlsreport.CertificateReport{classical}, "No post-quantum certificate was presented."},
		"its issuer's": {[]tlsreport.CertificateReport{classical, post}, "No post-quantum certificate was presented."},
	} {
		report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}, Certificates: c.sent}
		for scan, draw := range map[string]func(subject.Drawing, *tlsreport.Report, *judgement.Report){"QUIC": QUICDetails, "VNC": VNCDetails} {
			d := newLines()
			draw(d, report, nil)
			if !strings.Contains(d.text.String(), c.want) {
				t.Errorf("%s, %s: no %q", scan, name, c.want)
			}
		}
	}
}

// TestQUICGroupOrder: the order of a QUIC server's groups is explained where the scan
// knows which one it chose, and there are others.
func TestQUICGroupOrder(t *testing.T) {
	two := []tlsreport.GroupReport{{Name: "X25519MLKEM768"}, {Name: "x25519"}}
	for name, c := range map[string]struct {
		groups     []tlsreport.GroupReport
		preference string
		want       bool
	}{
		"chosen first": {two, tlsreport.PreferenceUnknownFirst, true},
		"not known":    {two, "", false},
		"only one":     {two[:1], tlsreport.PreferenceUnknownFirst, false},
	} {
		d := newLines()
		QUICDetails(d, &tlsreport.Report{
			ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
			KeyEstablishment: tlsreport.KeyEstablishmentReport{TLS13Groups: c.groups, TLS13GroupsPreference: c.preference},
		}, nil)
		if got := strings.Contains(d.text.String(), "The server chose the first group"); got != c.want {
			t.Errorf("%s: explained %v", name, got)
		}
	}
}
