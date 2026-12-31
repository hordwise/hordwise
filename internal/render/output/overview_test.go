package output

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/judge/tlsanswer"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/list"
	"github.com/hordwise/hordwise/internal/util/connect"
)

// TestSummarise checks the two summary lines for the cases that matter:
// no post-quantum key exchange, a hybrid one next to classical fallbacks,
// and a server that accepts nothing classical.
func TestSummarise(t *testing.T) {
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (elliptic curve + ML-KEM)", Primitives: []string{"X25519", "ML-KEM-768"}}
	classicalGroup := tlsreport.GroupReport{Name: "x25519", Type: "classical"}
	post := tlsreport.SchemeReport{Primitives: []string{"ML-DSA-65"}}
	classical := tlsreport.SchemeReport{Primitives: []string{"ECDSA", "P-256"}}
	tls13Only := []tlsreport.VersionReport{{Version: "TLS 1.2"}, {Version: "TLS 1.3", Supported: true}}
	withTLS12 := []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}, {Version: "TLS 1.3", Supported: true}}

	build := func(groups []tlsreport.GroupReport, schemes []tlsreport.SchemeReport, versions []tlsreport.VersionReport) *tlsreport.Report {
		report := &tlsreport.Report{ProtocolVersions: versions}
		report.KeyEstablishment.TLS13Groups = groups
		report.KeyEstablishment.TLS13GroupsPreference = tlsreport.PreferenceServer
		report.SignatureSchemes.TLS13 = schemes
		return report
	}
	// A server with TLS 1.2 only, which names no TLS 1.3 signature
	// schemes: the certificate it sent says what kind it has.
	old := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}},
		Certificates: []tlsreport.CertificateReport{{PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}}}}
	unordered := build([]tlsreport.GroupReport{hybrid, classicalGroup}, []tlsreport.SchemeReport{classical}, withTLS12)
	unordered.KeyEstablishment.TLS13GroupsPreference = ""
	cases := []struct {
		name                                  string
		report                                *tlsreport.Report
		keyEstablishment, certificate, status string
	}{
		{"TLS 1.2 only", old, "No PQ", "Classical", "Key establishment not ready"},
		{"classical only", build([]tlsreport.GroupReport{classicalGroup}, []tlsreport.SchemeReport{classical}, tls13Only), "No PQ", "Classical", "Key establishment not ready"},
		{"hybrid with fallbacks, classical certificate", build([]tlsreport.GroupReport{hybrid, classicalGroup}, []tlsreport.SchemeReport{classical}, withTLS12), "PQ with fallback", "Classical", "Ready"},
		{"classical first", build([]tlsreport.GroupReport{classicalGroup, hybrid}, []tlsreport.SchemeReport{classical}, withTLS12), "Classical preferred", "Classical", "Key establishment not ready"},
		{"the order is not known", unordered, "Unknown", "Classical", "Unknown"},
		{"hybrid with fallbacks, post-quantum certificate", build([]tlsreport.GroupReport{hybrid, classicalGroup}, []tlsreport.SchemeReport{post, classical}, withTLS12), "PQ with fallback", "PQ with fallback", "Ready"},
		{"nothing classical", build([]tlsreport.GroupReport{hybrid}, []tlsreport.SchemeReport{post}, tls13Only), "PQ only", "PQ", "Ready"},
	}
	for _, c := range cases {
		got := tlsanswer.Summarise(judgement.Trust{}, c.report)
		if !strings.HasPrefix(got.KeyEstablishment.String(), c.keyEstablishment) || got.Authentication.String() != c.certificate || got.Status.String() != c.status {
			t.Errorf("%s: got %q / %q / %q, want %q / %q / %q", c.name, got.KeyEstablishment.String(), got.Authentication.String(), got.Status.String(), c.keyEstablishment, c.certificate, c.status)
		}
	}
}

// asLine reads a summary line written as a report shows it.
func asLine(text string) judgement.Line {
	state, reason, _ := strings.Cut(text, " (")
	return judgement.Line{State: state, Reason: strings.TrimSuffix(reason, ")")}
}

// TestSummaryColours checks the HTML colours of the summary lines.
func TestSummaryColours(t *testing.T) {
	cases := map[string]string{
		"PQ only (X25519MLKEM768)":                  `<span class="good">PQ only</span> (<span class="name">X25519MLKEM768</span>)`,
		"PQ with fallback (X25519MLKEM768; also)":   `<span class="good">PQ with fallback</span> (<span class="name">X25519MLKEM768</span>; also)`,
		"Classical preferred (accepts)":             `<span class="fair">Classical preferred</span> (accepts)`,
		"No PQ (no post-quantum key establishment)": `<span class="bad">No PQ</span> (no post-quantum key establishment)`,
		"PQ in all software (TLS ready)":            `<span class="good">PQ in all software</span> (TLS ready)`,
		"PQ in some software (TLS ready)":           `<span class="fair">PQ in some software</span> (TLS ready)`,
		"PQ":                                        `<span class="good">PQ</span>`,
		"PQ in some":                                `<span class="fair">PQ in some</span>`,
		"Classical":                                 `<span class="fair">Classical</span>`,
		"Not checked":                               `Not checked`,
		"None found":                                `None found`,
		"Unknown":                                   `<span class="unknown">Unknown</span>`,
	}
	for in, want := range cases {
		if got := htmlText(summaryValue(asLine(in))); got != want {
			t.Errorf("htmlText(summaryValue(%q)) = %q, want %q", in, got, want)
		}
	}
}

// TestProofColours: a classical certificate or key is red where the policy refuses it, and
// amber where it does not, in the answers and in the table that explains them.
func TestProofColours(t *testing.T) {
	for word, want := range map[string][2]string{ // accepted, and refused
		"Classical": {levelFair, levelBad}, "PQ in some": {levelFair, levelBad}, "PQ": {levelGood, levelGood}, "PQ with fallback": {levelGood, levelGood}, "Not checked": {"", ""},
	} {
		for i, refused := range []bool{false, true} {
			sum := subject.Summary{Authentication: asLine(word + " (why)"), RefusesClassical: refused}
			if got := proofValue(sum); got != marked(want[i], word+" (why)") {
				t.Errorf("%s, refused %v: %q", word, refused, got)
			}
			for _, table := range guide(guideFor{servers: true, machines: true, refusesClassical: refused})[1].tables {
				for _, row := range table.words {
					if row.word == word && want[i] != "" && row.level != want[i] {
						t.Errorf("%s, refused %v: explained in the colour %q", word, refused, row.level)
					}
				}
			}
		}
	}
}

// TestStatusColours: "Key exchange not ready" is as bad as the key exchange
// is.
func TestStatusColours(t *testing.T) {
	for _, c := range []struct{ keyEstablishment, status, want string }{
		{"No PQ (no post-quantum key establishment)", "Key establishment not ready", `<span class="bad">Key establishment not ready</span>`},
		{"Classical preferred (accepts)", "Key establishment not ready", `<span class="fair">Key establishment not ready</span>`},
		{"PQ in some software (TLS partly ready)", "Key establishment not ready", `<span class="fair">Key establishment not ready</span>`},
		{"PQ with fallback", "Authentication not ready", `<span class="bad">Authentication not ready</span>`},
		{"PQ with fallback", "Ready (authentication not checked)", `<span class="good">Ready</span> (authentication not checked)`},
		{"Unknown", "Unknown", `<span class="unknown">Unknown</span>`},
	} {
		if got := htmlText(statusValue(subject.Summary{KeyEstablishment: asLine(c.keyEstablishment), Status: asLine(c.status)})); got != c.want {
			t.Errorf("with %q: got %q, want %q", c.keyEstablishment, got, c.want)
		}
	}
}

// TestSummariseHost checks the summary lines for a machine, worked out
// from its readiness answers.
func TestSummariseHost(t *testing.T) {
	yes, partly, no, none := machinereport.ReadyYes, machinereport.ReadyPartly, machinereport.ReadyNo, machinereport.ReadyNone
	cases := []struct {
		name                     string
		readiness                *machinereport.PQReadiness
		keyEstablishment, status string
	}{
		{"old report", nil, "Unknown", "Unknown"},
		{"nothing found", &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, none, machinereport.AnswerSSH, none)}, "None found (no TLS, SSH or VPN software)", "None found"},
		{"all ready, classical certificates", &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, yes, machinereport.AnswerSSH, yes, machinereport.AnswerCertificate, no)},
			"PQ in all software (TLS ready, SSH ready, no VPN found)", "Ready"},
		{"all ready, no certificates", &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, yes, machinereport.AnswerSSH, none, machinereport.AnswerCertificate, none)},
			"PQ in all software (TLS ready, no SSH found, no VPN found)", "Ready"},
		{"some ready", &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, partly, machinereport.AnswerSSH, yes, machinereport.AnswerCertificate, partly)},
			"PQ in some software (TLS partly ready, SSH ready, no VPN found)", "Key establishment not ready"},
		{"VPN not ready", &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, yes, machinereport.AnswerSSH, yes, machinereport.AnswerVPN, no, machinereport.AnswerCertificate, none)},
			"PQ in some software (TLS ready, SSH ready, VPN not ready)", "Key establishment not ready"},
		{"VPN ready", &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, yes, machinereport.AnswerSSH, none, machinereport.AnswerVPN, yes, machinereport.AnswerCertificate, none)},
			"PQ in all software (TLS ready, no SSH found, VPN ready)", "Ready"},
		{"none ready", &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, no, machinereport.AnswerSSH, no, machinereport.AnswerCertificate, yes)},
			"No PQ (TLS not ready, SSH not ready, no VPN found)", "Key establishment not ready"},
	}
	for _, c := range cases {
		got := summariseHost(list.All(), &machinereport.Report{PQReadiness: c.readiness})
		if !strings.HasPrefix(got.KeyEstablishment.String(), c.keyEstablishment) || !strings.HasPrefix(got.Status.String(), c.status) {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, got.KeyEstablishment.String(), got.Status.String(), c.keyEstablishment, c.status)
		}
	}
}

// TestSummariseClients checks the summary lines of client reports: a
// client is "PQ only" if it offers nothing classical (an IKE client, if every
// proposal requires post-quantum), and otherwise its order decides.
func TestSummariseClients(t *testing.T) {
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (elliptic curve + ML-KEM)", Primitives: []string{"X25519", "ML-KEM-768"}}
	classicalGroup := tlsreport.GroupReport{Name: "x25519", Type: "classical"}
	tls13 := []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}
	withTLS12 := []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}, {Version: "TLS 1.2", Supported: true}}
	post := tlsreport.SchemeReport{Primitives: []string{"ML-DSA-65"}}
	classical := tlsreport.SchemeReport{Primitives: []string{"ECDSA", "P-256"}}
	tlsCases := []struct {
		name                     string
		report                   *tlsreport.ClientReport
		keyEstablishment, status string
	}{
		{"nothing offered", &tlsreport.ClientReport{}, "Unknown", "Unknown"},
		{"classical only", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{classicalGroup}, ProtocolVersions: tls13}, "No PQ", "Key establishment not ready"},
		{"hybrid only, TLS 1.3 only", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid}, ProtocolVersions: tls13,
			SignatureSchemes: []tlsreport.SchemeReport{classical}}, "PQ only", "Ready"},
		{"hybrid, also TLS 1.2", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid}, ProtocolVersions: withTLS12,
			SignatureSchemes: []tlsreport.SchemeReport{post, classical}}, "PQ with fallback", "Ready"},
		{"hybrid and classical", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid, classicalGroup}, ProtocolVersions: tls13}, "PQ with fallback", "Ready"},
		{"classical first", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{classicalGroup, hybrid}, ProtocolVersions: tls13}, "Classical preferred", "Key establishment not ready"},
	}
	for _, c := range tlsCases {
		got := clientSummary(list.All(), &netreport.Client{TLS: c.report})
		if !strings.HasPrefix(got.KeyEstablishment.String(), c.keyEstablishment) || !strings.HasPrefix(got.Status.String(), c.status) {
			t.Errorf("TLS %s: got %q / %q, want %q / %q", c.name, got.KeyEstablishment.String(), got.Status.String(), c.keyEstablishment, c.status)
		}
	}

	mlkem := sshreport.AlgorithmReport{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519"}}
	curve := sshreport.AlgorithmReport{Name: "curve25519-sha256", Primitives: []string{"X25519"}}
	got := clientSummary(list.All(), &netreport.Client{SSH: &sshreport.ClientReport{KeyEstablishment: []sshreport.AlgorithmReport{mlkem, curve}}})
	if !strings.HasPrefix(got.KeyEstablishment.String(), "PQ with fallback") {
		t.Errorf("SSH client: got %q", got.KeyEstablishment.String())
	}

	kem := ikereport.AlgorithmReport{Name: "ML-KEM-768", Primitives: []string{"ML-KEM-768"}}
	proposal := func(optional bool) ikereport.ClientProposal {
		return ikereport.ClientProposal{AdditionalKeyEstablishmentMethods: []ikereport.AdditionalKeyEstablishment{{Round: 1, Optional: optional, Algorithms: []ikereport.AlgorithmReport{kem}}}}
	}
	ikeCases := []struct {
		name             string
		report           *ikereport.ClientReport
		keyEstablishment string
	}{
		{"required", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{proposal(false)}}, "PQ only (ML-KEM-768 required)"},
		{"optional", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{proposal(true)}}, "PQ with fallback"},
		{"one proposal without it", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{proposal(false), {}}}, "PQ with fallback"},
		{"first proposal without it", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{{}, proposal(false)}}, "Classical preferred"},
		{"none", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{{}}}, "No PQ"},
		{"IKEv1", &ikereport.ClientReport{Version: "IKEv1"}, "No PQ (IKEv1"},
	}
	for _, c := range ikeCases {
		if got := clientSummary(list.All(), &netreport.Client{IKE: c.report}); !strings.HasPrefix(got.KeyEstablishment.String(), c.keyEstablishment) {
			t.Errorf("IKE %s: got %q, want %q", c.name, got.KeyEstablishment.String(), c.keyEstablishment)
		}
	}
}

// TestSummariseNoAnswer: a TLS report with no version accepted (a QUIC
// service that did not answer) is unknown, as in the readiness report,
// not "No PQ".
func TestSummariseNoAnswer(t *testing.T) {
	report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3"}}}
	if got := tlsanswer.Summarise(judgement.Trust{}, report); got.KeyEstablishment.String() != "Unknown (no TLS version was accepted)" || got.Status.String() != "Unknown" {
		t.Errorf("got %+v", got)
	}
}

// TestSummariseNeverStarted: a scan that got no TLS connection says why, in words that
// claim no more than it knows.
func TestSummariseNeverStarted(t *testing.T) {
	for problem, want := range map[string]string{
		connect.NotListening + ": connection refused":           "nothing is listening on this port, or a firewall is refusing connections to it",
		connect.Unreachable + " (i/o timeout)":                  "Hordwise could not connect to the server",
		"XMPP needs a domain name. Scan by host name":           "not tested, as XMPP needs a domain name",
		tlsreport.NotAllowed + " (error 1130): Host 'a' is not": tlsreport.NotAllowed,
	} {
		report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3"}}, Problems: []string{problem}}
		if got := tlsanswer.Summarise(judgement.Trust{}, report).KeyEstablishment.String(); got != "Unknown ("+want+")" {
			t.Errorf("%q gives %q", problem, got)
		}
	}
}

// Every protocol the summary line counts is named in its reason, so a
// reader can tell "none found" from "not looked for". They come from one
// list (Set.HarvestNowAnswers), so a protocol added there appears here.
func TestSummariseHostNamesEveryProtocol(t *testing.T) {
	got := summariseHost(list.All(), &machinereport.Report{PQReadiness: &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, machinereport.ReadyYes, machinereport.AnswerSSH, machinereport.ReadyNone)}})
	for _, answer := range list.All().HarvestNowAnswers() {
		if !strings.Contains(got.KeyEstablishment.String(), answer.Label+" ") {
			t.Errorf("%q does not name %s", got.KeyEstablishment.String(), answer.Label)
		}
	}
	if names := list.All().HarvestNowAnswers(); len(names) < 3 || names[0].Protocol != machinereport.AnswerTLS || names[1].Protocol != machinereport.AnswerSSH {
		t.Errorf("the list starts %v", names)
	}
}
