package tlsanswer

import (
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/coverage"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/tlsreport"
)

var (
	hybrid    = tlsreport.GroupReport{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}
	classical = tlsreport.GroupReport{Name: "x25519", Primitives: []string{"X25519"}}
)

// accepting is the report of a server that accepts the versions given, and the
// groups in TLS 1.3.
func accepting(versions string, groups ...tlsreport.GroupReport) *tlsreport.Report {
	report := &tlsreport.Report{}
	for _, version := range []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"} {
		report.ProtocolVersions = append(report.ProtocolVersions,
			tlsreport.VersionReport{Version: version, Supported: strings.Contains(versions, version)})
	}
	report.KeyEstablishment.TLS13Groups = groups
	return report
}

// TestAnswers has a server of each kind, with the word of its summary and the
// readiness answer. They are worked out apart, so each case has both: they
// must never disagree.
func TestAnswers(t *testing.T) {
	preferring := func(preference string, report *tlsreport.Report) *tlsreport.Report {
		report.KeyEstablishment.TLS13GroupsPreference = preference
		return report
	}
	problem := func(text string, report *tlsreport.Report) *tlsreport.Report {
		report.Problems = append(report.Problems, text)
		return report
	}
	withSuite := func(primitive string, report *tlsreport.Report) *tlsreport.Report {
		report.CipherSuites = []tlsreport.CipherSuiteListing{{Version: "TLS 1.2", Suites: []tlsreport.CipherSuiteReport{{Primitives: []string{"RSA", primitive}}}}}
		return report
	}
	dtls := func(version string, groups ...tlsreport.GroupReport) *tlsreport.Report {
		report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: version, Supported: true}}}
		report.KeyEstablishment.TLS13Groups = groups
		return report
	}
	yes, no, unknown := machinereport.ReadyYes, machinereport.ReadyNo, machinereport.ReadyUnknown
	for _, c := range []struct {
		name         string
		report       *tlsreport.Report
		word, answer string
		why          string // part of the readiness answer's reason
	}{
		{"post-quantum only", accepting("TLS 1.3", hybrid), judgement.PQOnly, yes, "X25519MLKEM768"},
		{"TLS 1.2 beside it is a fallback", accepting("TLS 1.2, TLS 1.3", hybrid), judgement.PQWithFallback, yes, "X25519MLKEM768"},
		{"the server puts post-quantum first", preferring(tlsreport.PreferenceServer, accepting("TLS 1.3", hybrid, classical)), judgement.PQWithFallback, yes, ""},
		{"the server puts classical first", preferring(tlsreport.PreferenceServer, accepting("TLS 1.3", classical, hybrid)), judgement.ClassicalPreferred, yes, ""},
		{"the client's order counts", preferring(tlsreport.PreferenceClient, accepting("TLS 1.3", classical, hybrid)), judgement.PQWithFallback, yes, ""},
		{"a cipher with no encryption", withSuite("NULL-cipher", accepting("TLS 1.2, TLS 1.3", hybrid)), judgement.EncryptionOptional, yes, ""},
		{"an ordinary cipher", withSuite("AES-128", accepting("TLS 1.2, TLS 1.3", hybrid)), judgement.PQWithFallback, yes, ""},
		{"TLS 1.3 without post-quantum", accepting("TLS 1.3", classical), judgement.NoPQ, no, "no ML-KEM group"},
		{"no TLS 1.3", accepting("TLS 1.1, TLS 1.2"), judgement.NoPQ, no, "newest accepted is TLS 1.2"},
		{"DTLS 1.3 without post-quantum", dtls("DTLS 1.3", classical), judgement.NoPQ, no, "no ML-KEM group"},
		{"DTLS 1.2", dtls("DTLS 1.2"), judgement.NoPQ, no, "newest accepted is DTLS 1.2"},
		{"nothing accepted", accepting(""), judgement.Unknown, unknown, "no TLS version"},
		{"it has no TLS", problem(tlsreport.NoTLS+" on this port", accepting("")), judgement.NoPQ, no, tlsreport.NoTLS},
		{"it is busy", problem(tlsreport.ServerBusy+", and", accepting("")), judgement.Unknown, unknown, tlsreport.ServerBusy},
		{"it has no certificate yet", problem(tlsreport.NoTLSCertificate, accepting("")), judgement.Unknown, unknown, tlsreport.NoTLSCertificate},
		{"it may have none", problem(tlsreport.MaybeNoTLSCertificate+". It", accepting("")), judgement.Unknown, unknown, tlsreport.MaybeNoTLSCertificate},
		{"TLS 1.3, but its groups were not listed", accepting("TLS 1.3"), judgement.Unknown, unknown, "could not be listed"},
		{"the scan stopped early", problem(coverage.StoppedEarly+"refused", accepting("TLS 1.3", classical)), judgement.Unknown, unknown, "stopped early"},
		{"an offer unanswered", problem(tlsreport.UnansweredPostQuantum+" X", accepting("TLS 1.3", classical)), judgement.Unknown, unknown, "were not answered"},
		{"nothing said about TLS 1.2", silentAbout("TLS 1.2", accepting("TLS 1.3", hybrid)), judgement.Unknown, yes, "X25519MLKEM768"},
		{"TLS 1.2 refused for another reason", problem(tlsreport.UndecidedTLS12+", as X", accepting("TLS 1.3", hybrid)), judgement.Unknown, yes, "X25519MLKEM768"},
		{"nothing said about DTLS 1.2", silentAbout("DTLS 1.2", accepting("DTLS 1.3", hybrid)), judgement.Unknown, yes, "X25519MLKEM768"},
		{"nothing said about TLS 1.0", silentAbout("TLS 1.0", accepting("TLS 1.3", hybrid)), judgement.PQOnly, yes, ""},
		{"TLS 1.2 unanswered by a VNC server", problem(tlsreport.UnansweredTLS12+", nor", accepting("TLS 1.3", hybrid)), judgement.Unknown, yes, "X25519MLKEM768"},
		{"nor about it, with a fallback anyway", silentAbout("TLS 1.2", preferring(tlsreport.PreferenceServer, accepting("TLS 1.3", hybrid, classical))), judgement.PQWithFallback, yes, ""},
		{"nothing said about classical groups", problem(tlsreport.UnansweredClassical+" x25519, so", accepting("TLS 1.3", hybrid)), judgement.Unknown, yes, "X25519MLKEM768"},
		{"nor about some, with a fallback anyway", problem(tlsreport.UnansweredClassical+" x25519, so", preferring(tlsreport.PreferenceServer, accepting("TLS 1.3", hybrid, classical))), judgement.PQWithFallback, yes, ""},
		{"another problem changes nothing", problem("a certificate could not be read", accepting("TLS 1.3", classical)), judgement.NoPQ, no, ""},
		{"found before the scan stopped", problem(coverage.StoppedEarly+"refused", accepting("TLS 1.3", hybrid)), judgement.PQOnly, yes, ""},
	} {
		if got := Summarise(judgement.Trust{}, c.report).KeyEstablishment; got.State != c.word {
			t.Errorf("%s: the summary says %q, want %q", c.name, got, c.word)
		}
		if got := Answer(judgement.Trust{}, c.report); got.Answer != c.answer || !strings.Contains(got.Why, c.why) {
			t.Errorf("%s: the answer is %q (%s), want %q (%s)", c.name, got.Answer, got.Why, c.answer, c.why)
		}
	}
}

// silentAbout is report with a version whose offer got no answer.
func silentAbout(version string, report *tlsreport.Report) *tlsreport.Report {
	report.ProtocolVersions = append(report.ProtocolVersions, tlsreport.VersionReport{Version: version, Unanswered: true})
	return report
}

// TestOtherWaysIn: another way into the server is a fallback if it encrypts,
// and leaves encryption optional if it does not.
func TestOtherWaysIn(t *testing.T) {
	for primitive, want := range map[string]string{"RSA": judgement.PQWithFallback, "VNC-no-encryption": judgement.EncryptionOptional} {
		if got := SummariseWith(judgement.Trust{}, accepting("TLS 1.3", hybrid), [][]string{{primitive}}).KeyEstablishment.State; got != want {
			t.Errorf("%s: %q, want %q", primitive, got, want)
		}
	}
}
