package tls

// This file makes TLS a subject for clients (see subject.Client): a TLS
// client, or a STARTTLS one, that connects in listening mode. Reading what
// the client sends is in package tlsscan (client.go).

import (
	"fmt"
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/catalogue"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/netreport"
	"github.com/dernspur/dernspur/internal/data/report/tlsreport"
	"github.com/dernspur/dernspur/internal/judge/tlsanswer"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/subject/layout"
)

// ClientSubject is a TLS client as a subject. It holds nothing.
type ClientSubject struct{}

var (
	_ subject.Client = ClientSubject{}
	_ subject.Ranked = ClientSubject{}
)

func (ClientSubject) Name() string { return Name }

func (ClientSubject) Present(report *netreport.Client) bool { return report.TLS != nil }

// BestFirst is the order the findings are listed in.
func (ClientSubject) BestFirst() []string { return BestFirst() }

// Judge classifies everything the client offered.
func (ClientSubject) Judge(report *netreport.Client, c subject.Classifier, f subject.Findings) {
	tls := report.TLS

	// A client lists its groups in its order of preference, so what is
	// classical is a fallback if a post-quantum group comes first.
	fallback := subject.FallbackInOrder(c, Name, exchanges(usableGroups(tls)))
	// tls12 judges what may be a part of TLS 1.2. The groups are not: a client has one
	// list of them for every version.
	tls12 := func(category, name string, primitives []string) judgement.Verdict {
		verdict := fallback.ClassifyTLS12(c, Name, "", name, primitives)
		if family(tls) == "DTLS" {
			verdict = judgement.ForDTLS(verdict)
		}
		if category == "Protocol version" {
			verdict = withoutOwnName(verdict, primitives)
		}
		f.Note(category, name, verdict)
		return verdict
	}

	for i := range tls.ProtocolVersions {
		v := &tls.ProtocolVersions[i]
		f.Judge(tlsreport.PartVersion, v.Version, tls12("Protocol version", v.Version, v.Primitives))
	}
	for i := range tls.CipherSuites {
		s := &tls.CipherSuites[i]
		f.Judge(tlsreport.PartCipherSuite, s.Name, tls12("Cipher suite", s.Name, SuitePrimitives(s.Primitives)))
	}
	for i := range tls.Groups {
		g := &tls.Groups[i]
		verdict := fallback.Classify(c, Name, subject.UseKeyEstablishment, g.Name, g.Primitives)
		f.Note("Key establishment group", g.Name, verdict)
		f.Judge(tlsreport.PartGroup, g.Name, verdict)
	}
	for i := range tls.SignatureSchemes {
		s := &tls.SignatureSchemes[i]
		verdict := c.ClassifyAs(Name, subject.UseEndEntity, s.Name, s.Primitives)
		f.Note("Signature scheme"+forAuthentication, tlsreport.SchemeLabelIn(family(tls), s.Name), verdict)
		f.Judge(tlsreport.PartSignatureScheme, s.Name, verdict)
	}
	for i := range tls.CertificateSignatureSchemes {
		s := &tls.CertificateSignatureSchemes[i]
		verdict := c.ClassifyAs(Name, subject.UseCertificateAuthority, s.Name, s.Primitives)
		f.Note("Certificate signature scheme", tlsreport.SchemeLabelIn(family(tls), s.Name), verdict)
		f.Judge(tlsreport.PartCertificateSignatureScheme, s.Name, verdict)
	}
}

// usableGroups are the groups the client could agree on: post-quantum ones,
// drafts too, exist only in TLS 1.3, so they are left out if the client offers
// older versions alone. If its versions were not read, all of them stay. This
// is a fact about TLS, not an answer: whether a group that stays counts is for
// the policy's Trust to say.
func usableGroups(tls *tlsreport.ClientReport) []tlsreport.GroupReport {
	if len(tls.ProtocolVersions) == 0 || offers13(tls) {
		return tls.Groups
	}
	return slices.DeleteFunc(slices.Clone(tls.Groups), func(g tlsreport.GroupReport) bool { return slices.ContainsFunc(g.Primitives, catalogue.IsKEMOrDraft) })
}

// offers13 says whether the client offers TLS 1.3 or DTLS 1.3.
func offers13(tls *tlsreport.ClientReport) bool {
	return slices.ContainsFunc(tls.ProtocolVersions, func(v tlsreport.VersionReport) bool { return strings.HasSuffix(v.Version, " 1.3") })
}

// whyNone is why the client has no post-quantum key exchange: the usual words,
// or that it lists a group which it cannot use.
func whyNone(tls *tlsreport.ClientReport, usual string) string {
	if len(usableGroups(tls)) < len(tls.Groups) {
		return "lists a post-quantum group, but does not offer " + family(tls) + " 1.3, which it needs"
	}
	return usual
}

// whyNoGroups says in a few words why nothing was read of what the client offers.
func whyNoGroups(problems []string) string {
	if slices.ContainsFunc(problems, func(problem string) bool { return strings.Contains(problem, "in the old SSL 2.0 form") }) {
		return "the client used the old SSL 2.0 form"
	}
	return "no key establishment list was read"
}

// family is "DTLS" for a client that offers DTLS, or else "TLS".
func family(tls *tlsreport.ClientReport) string {
	for _, version := range tls.ProtocolVersions {
		if strings.HasPrefix(version.Version, "DTLS ") {
			return "DTLS"
		}
	}
	return "TLS"
}

// Summary works out the summary lines for a TLS client.
func (ClientSubject) Summary(report *netreport.Client) subject.Summary {
	tls := report.TLS
	groups := tlsanswer.CountGroups(report.Trust, usableGroups(tls))
	certificates := subject.ClientProof(subject.SignatureKinds(report.Trust, tls.SignatureSchemes), "certificates")
	for _, version := range tls.ProtocolVersions {
		if !strings.HasSuffix(version.Version, " 1.3") {
			groups.AddOlder() // TLS 1.2 and older have no post-quantum key exchange
		}
	}
	for _, suite := range tls.CipherSuites {
		groups.AddProtection(suite.Primitives)
	}
	var line judgement.Line
	switch {
	case groups.Any():
		line = subject.ClientKeyEstablishmentLine(groups, groups.InOrder())
	case len(tls.Groups) == 0 && len(tls.ProtocolVersions) == 0:
		line = judgement.Line{State: judgement.Unknown, Reason: whyNoGroups(tls.Problems)}
	default:
		line = judgement.Line{State: judgement.NoPQ, Reason: groups.Without(whyNone(tls, "no post-quantum key establishment offered"))}
	}
	return report.Trust.Summarise(line, certificates)
}

// Readiness looks for a post-quantum group in what the client offered.
func (ClientSubject) Readiness(report *netreport.Client) subject.Answer {
	tls := report.TLS
	var answer subject.Answer
	groups := tlsanswer.CountGroups(report.Trust, usableGroups(tls))
	switch {
	case groups.Any():
		answer = subject.Answer{Answer: machinereport.ReadyYes, Why: "offers " + groups.List()}
	case len(tls.ProtocolVersions) == 0:
		answer = subject.Answer{Answer: machinereport.ReadyUnknown, Why: "its offer could not be read"}
	default:
		answer = subject.Answer{Answer: machinereport.ReadyNo, Why: groups.Without(whyNone(tls, "offers no ML-KEM group"))}
	}
	if name := tls.ServerNameRequested; name != "" {
		answer.Why += " (asked for " + name + ")"
	}
	return answer
}

// Draw writes every section of a TLS client report, in the same order and
// under the same names as a TLS server report.
func (s ClientSubject) Draw(report *netreport.Client, v *judgement.Report, d subject.Drawing) {
	tls := report.TLS
	d.Gap()
	d.Table(0, [][]string{
		{"Host name requested:", stated(tls, tls.ServerNameRequested)},
		{"Application protocols:", stated(tls, strings.Join(tls.ALPNProtocols, ", "))},
	})
	d.Summary(s.Summary(report))
	d.Findings(v, tls.Problems)

	layout.VersionsSection(d, family(tls), "the client offers", family(tls)+" 1.3")
	rows := [][]string{}
	for _, version := range tls.ProtocolVersions {
		rows = append(rows, []string{version.Version, d.VerdictCell(v.Of(tlsreport.PartVersion, version.Version))})
	}
	d.NamedTable(2, []string{"VERSION", d.VerdictColumn()}, rows)

	d.Section("KEY ESTABLISHMENT", "")
	d.Subheading("Groups")
	d.Note(orderNote)
	layout.GroupTable(d, tls.Groups, v, tlsreport.PartGroup)
	drawKeyShares(d, tls)

	layout.CipherSuitesSection(d, family(tls))
	d.Note(orderNote)
	rows = [][]string{}
	for _, suite := range tls.CipherSuites {
		rows = append(rows, []string{suite.Name, suite.ID, layout.SuiteKeyEstablishment(suite), layout.SuiteAuthentication(suite), d.VerdictCell(v.Of(tlsreport.PartCipherSuite, suite.Name))})
	}
	d.NamedTable(2, []string{"NAME", "ID", "KEY ESTABLISHMENT", "AUTHENTICATION", d.VerdictColumn()}, rows)

	d.Section("SIGNATURE SCHEMES", signatureSentence)
	d.Note(signatureNote(tls.SignatureSchemes))
	if len(tls.SignatureSchemes) > 0 {
		d.Note(orderNote)
	}
	// Most clients do not send a separate list for certificates. Only a client
	// that did needs headings to tell its two lists apart.
	if len(tls.CertificateSignatureSchemes) == 0 {
		layout.SchemeTable(d, 2, family(tls), tls.SignatureSchemes, v, tlsreport.PartSignatureScheme)
	} else {
		d.Subheading("For the server's signature on the connection")
		layout.SchemeTable(d, 4, family(tls), tls.SignatureSchemes, v, tlsreport.PartSignatureScheme)
		d.Subheading("For the signatures in certificates")
		layout.SchemeTable(d, 4, family(tls), tls.CertificateSignatureSchemes, v, tlsreport.PartCertificateSignatureScheme)
	}

	// One thing per line, so a list rather than a table of one column.
	d.List("OTHER SIGNALS", shownSignals(tls.Signals))

	d.Section("EXTENSIONS SENT", "")
	if len(tls.Extensions) == 0 {
		d.Note("None were found.")
	} else {
		rows = [][]string{}
		for _, text := range tls.Extensions {
			extension := tlsreport.ReadExtension(text)
			rows = append(rows, []string{extension.Name, extension.ID, extension.Meaning})
		}
		d.NamedTable(2, []string{"NAME", "ID", "MEANING"}, rows)
	}

	drawTranscript(d, report)
	d.Problems(tls.Problems)
	d.Notes(tls.Notes, v)
}

// stated is something optional that a client can say in its first message, or words for a
// client that left it out. If the message could not be read, neither is known.
func stated(tls *tlsreport.ClientReport, value string) string {
	switch {
	case value != "":
		return value
	case len(tls.ProtocolVersions) == 0:
		return "not known"
	}
	return "not stated by the client"
}

// drawKeyShares writes the public keys that the client sent in advance. They came with
// (D)TLS 1.3, so a client that does not offer it has nothing to say here.
func drawKeyShares(d subject.Drawing, tls *tlsreport.ClientReport) {
	if len(tls.KeyShares) == 0 && !offers13(tls) {
		return
	}
	d.Subheading("Key shares sent")
	if len(tls.KeyShares) == 0 {
		d.Note("The client did not send a public key in advance. It waits for the server to choose a group.")
		return
	}
	d.Note("The client sent a public key in advance for each of these groups, as it expects the server to choose one of them. " +
		"The server can still ask for any other group that the client offers.")
	rows := [][]string{}
	for _, share := range tls.KeyShares {
		rows = append(rows, []string{share.Name, share.ID, fmt.Sprintf("%d bytes", share.KeyBytes)})
	}
	d.NamedTable(4, []string{"NAME", "ID", "KEY SIZE"}, rows)
}

// orderNote says, under a list, that it is in the client's order. Clients
// always list best first as they see it, so the order is the client's
// preference. It does not say what a connection uses: in TLS the server chooses.
const orderNote = "The client sent this list in its own order of preference. A server can follow that order or use its own."

// signatureSentence says what the signature schemes of a client are. A service's
// report has its own sentence, as there they prove the server's own identity.
const signatureSentence = "Signature schemes are the algorithms that the client accepts as proof of a server's identity. " +
	"They play no part in encrypting the traffic: see KEY ESTABLISHMENT and CIPHER SUITES for that."

// shownSignals leaves out the signals that are session features of TLS 1.2 and older:
// secure renegotiation and extended master secret. No policy judges them, and a
// service's report does not show them either. JSON reports and the CBOM keep them.
func shownSignals(signals []string) []string {
	return slices.DeleteFunc(slices.Clone(signals), func(signal string) bool {
		return strings.HasPrefix(signal, "TLS_EMPTY_RENEGOTIATION_INFO_SCSV") ||
			strings.HasPrefix(signal, "renegotiation_info") || strings.HasPrefix(signal, "extended_master_secret")
	})
}

// signatureNote says in one sentence what the signature schemes a client
// accepts mean.
func signatureNote(schemes []tlsreport.SchemeReport) string {
	kinds := subject.SignatureKinds(judgement.Trust{}, schemes) // what is there, whether or not it is trusted
	switch {
	case kinds.Any() && kinds.Classical:
		return "The client accepts both post-quantum and classical certificates."
	case kinds.Any():
		return "The client accepts only post-quantum certificates."
	}
	return "The client accepts only classical certificates. This is a future risk: it does not put traffic recorded today at risk."
}

// drawTranscript writes, for a STARTTLS client, what was said before TLS
// started. It is particular to the protocol, so it comes after the detail
// sections, just before NOTES.
func drawTranscript(d subject.Drawing, report *netreport.Client) {
	if len(report.StartTLSTranscript) == 0 {
		return
	}
	d.Section("CONVERSATION BEFORE TLS ("+report.BeforeTLS()+")", "")
	for _, said := range report.StartTLSTranscript {
		d.Line(2, said)
	}
}

// AddToCBOM adds the TLS client's offer to the CBOM and describes the
// client; the CBOM builds the components (see subject.CBOM.AddTLSClient).
func (ClientSubject) AddToCBOM(report *netreport.Client, b subject.CBOM) {
	b.AddTLSClient(report)
	b.AddNotes(report.TLS.Notes, report.TLS.Problems)
}
