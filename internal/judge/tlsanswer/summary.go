// Package tlsanswer says what a TLS report means for post-quantum
// readiness: the summary lines and the answer. The TLS subjects, the
// readiness report and the text reports all use it, so they cannot
// disagree.
package tlsanswer

// The two summary lines of a TLS report, and the readiness answer. Both are
// made from the same facts and must never disagree, so they are together.

import (
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/certinfo"
	"github.com/dernspur/dernspur/internal/data/report/coverage"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/tlsreport"
	"github.com/dernspur/dernspur/internal/subject"
)

// CountGroups counts the TLS 1.3 groups that are post-quantum, and the rest.
func CountGroups(trust judgement.Trust, groups []tlsreport.GroupReport) *subject.Tally {
	tally := subject.CountKeyEstablishmentMethods(trust)
	for _, group := range groups {
		tally.Add(group.Name, group.Primitives)
	}
	return tally
}

// oldVersionAccepted is true if the server accepts any version older than
// TLS 1.3 (or DTLS 1.3). Those versions have no post-quantum key exchange,
// so a client that cannot do TLS 1.3 gets a classical one.
func oldVersionAccepted(versions []tlsreport.VersionReport) bool {
	for _, version := range versions {
		if version.Supported && !isTLS13(version.Version) {
			return true
		}
	}
	return false
}

// isTLS13 says whether a version is TLS 1.3 or DTLS 1.3, the first with
// post-quantum key exchange.
func isTLS13(version string) bool { return strings.HasSuffix(version, " 1.3") }

// anyVersionAccepted says whether the server accepted any version at all.
func anyVersionAccepted(versions []tlsreport.VersionReport) bool {
	for _, version := range versions {
		if version.Supported {
			return true
		}
	}
	return false
}

// Summarise works out the summary lines for a TLS report. trust is that of
// the report it is part of.
func Summarise(trust judgement.Trust, report *tlsreport.Report) subject.Summary {
	return SummariseWith(trust, report, nil)
}

// SummariseWith is Summarise for a TLS report that is one way into a server
// among others: otherWays holds the primitives of each one that does not go
// through this TLS (a VNC server's other security types). They count as
// classical key exchange, or as no encryption.
func SummariseWith(trust judgement.Trust, report *tlsreport.Report, otherWays [][]string) subject.Summary {
	if report.OffersNoTLS() { // nothing proves the server's identity either
		return trust.Summarise(judgement.Line{State: judgement.NoPQ, Reason: tlsreport.NoTLS}, judgement.Line{})
	}
	groups := CountGroups(trust, report.KeyEstablishment.TLS13Groups)
	order := orderOf(groups, report.KeyEstablishment)
	if oldVersionAccepted(report.ProtocolVersions) || len(otherWays) > 0 {
		groups.AddOlder()
	}
	for _, primitives := range otherWays {
		groups.AddProtection(primitives)
	}
	for _, listing := range report.CipherSuites {
		for _, suite := range listing.Suites {
			groups.AddProtection(suite.Primitives)
		}
	}
	return trust.Summarise(keyEstablishment(groups, order, report), subject.Proof(certificateKinds(trust, report)))
}

// orderOf says whether a client that prefers a post-quantum group gets it. In
// TLS 1.3 the server chooses the group, by its own order or by the client's.
func orderOf(groups *subject.Tally, kex tlsreport.KeyEstablishmentReport) subject.Fallback {
	switch {
	case kex.TLS13GroupsPreference == tlsreport.PreferenceServer, kex.TLS13GroupsPreference == tlsreport.PreferenceUnknownFirst:
		return groups.InOrder()
	case kex.TLS13GroupsPreference == tlsreport.PreferenceClient, !groups.Classical: // with nothing classical, any order gives one
		return groups.IfAny()
	}
	return subject.FallbackUnknown
}

// keyEstablishment words the first line. Without a post-quantum group, it calls
// unknown the same cases as the readiness answer (see Answer), so the two
// never disagree.
func keyEstablishment(groups *subject.Tally, order subject.Fallback, report *tlsreport.Report) judgement.Line {
	if groups.Any() {
		line := subject.KeyEstablishmentLine(groups, order)
		// "Only" needs a refusal of TLS 1.2, not silence.
		if line.State == judgement.PQOnly && (hasProblem(report, tlsreport.UnansweredTLS12) || hasProblem(report, tlsreport.UndecidedTLS12) || hasProblem(report, tlsreport.UnansweredDTLS12)) {
			return judgement.Line{State: judgement.Unknown, Reason: "accepts " + groups.List() + ", but did not say whether it accepts TLS 1.2"}
		}
		if line.State == judgement.PQOnly && slices.ContainsFunc(report.Problems, tlsreport.SaysUnansweredClassical) {
			return judgement.Line{State: judgement.Unknown, Reason: "accepts " + groups.List() + ", but did not say whether it accepts classical key establishment"}
		}
		return line
	}
	for _, problem := range report.Problems {
		if coverage.SaysStoppedEarly(problem) {
			return judgement.Line{State: judgement.Unknown, Reason: "the scan stopped early"}
		}
		if tlsreport.SaysUnansweredPostQuantum(problem) {
			return judgement.Line{State: judgement.Unknown, Reason: "some offers were not answered"}
		}
	}
	if !anyVersionAccepted(report.ProtocolVersions) {
		return judgement.Line{State: judgement.Unknown, Reason: noVersionReason(report)}
	}
	for _, version := range report.ProtocolVersions {
		// A server that accepts TLS 1.3 accepts some group in it, which may be
		// a post-quantum one, so none listed means the scan did not find out.
		if version.Supported && isTLS13(version.Version) && len(report.KeyEstablishment.TLS13Groups) == 0 {
			return judgement.Line{State: judgement.Unknown, Reason: "TLS 1.3 accepted, but its key establishment groups could not be listed"}
		}
	}
	return judgement.Line{State: judgement.NoPQ, Reason: groups.Without("no post-quantum key establishment")}
}

// noVersionReason is why nothing is known of a server that accepted no version of TLS.
func noVersionReason(report *tlsreport.Report) string {
	why := report.WhyNoTLSYet()
	switch {
	case why == tlsreport.NeedsDomain: // the server was not asked anything
		return "not tested, as " + why
	case why != "":
		return why
	case slices.ContainsFunc(report.Problems, tlsreport.SaysNoQUICAnswer):
		return "the server did not answer"
	case hasProblem(report, tlsreport.QUICRefused):
		// A load balancer or a gateway may have refused it, and not the server itself.
		// The problem has this advice only if the scan gave no name.
		if slices.ContainsFunc(report.Problems, func(problem string) bool { return strings.Contains(problem, "--sni") }) {
			return "the connection was refused, perhaps because the server needs a host name"
		}
		return "the connection was refused"
	case slices.ContainsFunc(report.Problems, tlsreport.SaysNoQUICConnection):
		return "no QUIC connection succeeded"
	}
	return "no TLS version was accepted"
}

// hasProblem says whether the scan reported a problem that starts so.
func hasProblem(report *tlsreport.Report, start string) bool {
	return slices.ContainsFunc(report.Problems, func(problem string) bool { return strings.HasPrefix(problem, start) })
}

// certificateKinds says which kinds of certificate a server can prove itself
// with: from the signature schemes it accepts in TLS 1.3, else in TLS 1.2,
// else from the keys of the certificates it sent.
func certificateKinds(trust judgement.Trust, report *tlsreport.Report) *subject.Tally {
	for _, schemes := range [][]tlsreport.SchemeReport{report.SignatureSchemes.TLS13, report.SignatureSchemes.TLS12} {
		if len(schemes) > 0 {
			return subject.SignatureKinds(trust, schemes)
		}
	}
	keys := subject.CountSignatures(trust)
	for _, certificate := range report.Certificates {
		keys.Add(certificate.PublicKey.Text(), keyPrimitives(certificate.PublicKey))
	}
	return keys
}

func keyPrimitives(key certinfo.PublicKeyReport) []string {
	return certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve)
}

// Answer answers the readiness question for a TLS server scan: does it
// accept a post-quantum key exchange?
func Answer(trust judgement.Trust, report *tlsreport.Report) subject.Answer {
	if report.OffersNoTLS() {
		return subject.Answer{Answer: machinereport.ReadyNo, Why: tlsreport.NoTLS}
	}
	newest, hasTLS13 := "", false
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			newest = version.Version // the list runs from oldest to newest
			hasTLS13 = hasTLS13 || isTLS13(version.Version)
		}
	}
	groups := CountGroups(trust, report.KeyEstablishment.TLS13Groups)
	if groups.Any() {
		return subject.Answer{Answer: machinereport.ReadyYes, Why: "accepts " + groups.List()}
	}
	for _, problem := range report.Problems {
		if coverage.SaysStoppedEarly(problem) {
			return subject.Answer{Answer: machinereport.ReadyUnknown, Why: "the scan stopped early, and the results are incomplete"}
		}
	}
	for _, problem := range report.Problems {
		if tlsreport.SaysUnansweredPostQuantum(problem) {
			return subject.Answer{Answer: machinereport.ReadyUnknown, Why: "the result is incomplete, as some offers were not answered"}
		}
	}
	switch {
	case newest == "":
		return subject.Answer{Answer: machinereport.ReadyUnknown, Why: noVersionReason(report)}
	case !hasTLS13:
		return subject.Answer{Answer: machinereport.ReadyNo, Why: "no TLS 1.3 (newest accepted is " + newest + "), which post-quantum key establishment needs"}
	case len(report.KeyEstablishment.TLS13Groups) == 0:
		return subject.Answer{Answer: machinereport.ReadyUnknown, Why: "TLS 1.3 accepted, but its key establishment groups could not be listed"}
	}
	return subject.Answer{Answer: machinereport.ReadyNo, Why: groups.Without(NoGroup)}
}

// NoGroup starts the reason of a service that has TLS 1.3 and accepts no
// post-quantum group.
const NoGroup = "TLS 1.3, but no ML-KEM group accepted"
