// Package vnc is VNC (remote desktop) as a subject.
package vnc

// This file makes VNC a subject (see package subject): everything about VNC
// except how a report is laid out is here. The scan itself is in package
// scan/protocols/vnc.
//
// A VNC server's report has two parts: the VNC one (its security types) and,
// if it offers TLS (VeNCrypt), a TLS one, which the TLS subject knows how to
// judge, summarise and draw. The two are one server, so VNC draws and adds
// the TLS part inside its own sections, and the TLS subject steps aside
// (see subject.Embedding).

import (
	"slices"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/vncreport"
	"github.com/hordwise/hordwise/internal/judge/tlsanswer"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/layout"
	"github.com/hordwise/hordwise/internal/subject/tls"
)

// Name is the subject's name: the key of its verdicts in the JSON, and the
// protocol's name in a policy file and with --protocol.
const Name = "vnc"

// Subject is VNC as a subject. It holds nothing: every method works on the
// report it is given.
type Subject struct{}

var (
	_ subject.Server      = Subject{}
	_ subject.Embedding   = Subject{}
	_ subject.OwnProtocol = Subject{}
)

func (Subject) Name() string { return Name }

func (Subject) Present(report *netreport.Service) bool { return report.VNC != nil }

// Embeds: the TLS report is drawn and added to the CBOM inside VNC's own.
func (Subject) Embeds() []string { return []string{tls.Name} }

// Its protocol, and the names that a policy can have rules for.

func (Subject) Protocol() string         { return Name }
func (Subject) AlgorithmNames() []string { return vncreport.AllAlgorithmNames() }

// Judge classifies each security type by its cryptography. One with none is not judged, unless
// the policy has a rule for its name. VeNCrypt with a certificate has none of its own: the TLS
// scan read it, and the TLS subject judges that.
func (Subject) Judge(report *netreport.Service, c subject.Classifier, f subject.ServerFindings) {
	for i := range report.VNC.SecurityTypes {
		t := &report.VNC.SecurityTypes[i]
		cryptography := t.Cryptography()
		verdict := c.ClassifyAs(Name, useOf(t), t.Name, cryptography)
		if len(cryptography) == 0 && verdict.Classification == judgement.NotCovered {
			continue
		}
		f.Judge(vncreport.PartSecurityType, t.Name, verdict)
		f.Note("Security type", t.Name, verdict)
	}
}

// useOf is the use that a security type is judged for. The RSA key of an RSA-AES type
// encrypts the secrets that the session's keys are made from, and its hash is part of
// that: nothing is signed. A Diffie-Hellman login agrees the key that hides its password.
func useOf(t *vncreport.TypeReport) string {
	if slices.Contains(t.Primitives, "RSA-key-transport") || slices.Contains(t.Primitives, "DHE") {
		return subject.UseKeyEstablishment
	}
	return subject.UseEndEntity
}

// tlsNotRead is why nothing is known of the TLS a server offers, or "" if the
// scan read it or there is none to read. That TLS may have post-quantum key
// exchange, so the answer is then "unknown", not "no". The summary and the
// readiness answer both ask here, so they cannot disagree.
//
// Anonymous TLS is not examined either, but its answer is known: TLS 1.3,
// which ML-KEM needs, has no anonymous form.
func tlsNotRead(report *netreport.Service) string {
	switch {
	case report.TLS != nil:
		return ""
	case slices.ContainsFunc(report.VNC.SecurityTypes, func(t vncreport.TypeReport) bool { return t.Subtype && vncreport.UsesScannedTLS(t) }):
		return "it offers TLS, but the TLS handshake failed"
	case slices.ContainsFunc(report.VNC.Problems, func(problem string) bool { return strings.HasPrefix(problem, vncreport.SubtypesProblem) }):
		return "it offers VeNCrypt, but its types could not be listed"
	}
	return ""
}

// Summary works out the summary lines. Only the security types that
// use TLS with a certificate (VeNCrypt's X509 types) go through the TLS the
// scan examined. Every other type is another way in: a classical one (RSA-AES,
// anonymous TLS), or one with no encryption (none, or a password only). A server with no TLS at all is
// "No PQ".
func (Subject) Summary(report *netreport.Service) subject.Summary {
	if len(report.VNC.SecurityTypes) == 0 {
		if slices.ContainsFunc(report.VNC.Problems, func(problem string) bool { return strings.HasPrefix(problem, vncreport.RefusedProblem) }) {
			return judgement.UnknownSummary("the server refused the connection")
		}
		return judgement.UnknownSummary("no security types were read")
	}
	if why := tlsNotRead(report); why != "" {
		return judgement.UnknownSummary(why)
	}
	if report.TLS == nil {
		return report.Trust.Summarise(judgement.Line{State: judgement.NoPQ, Reason: "no post-quantum key establishment"}, judgement.Line{})
	}
	others := [][]string{}
	for _, t := range vncreport.OtherWays(report.VNC.SecurityTypes) {
		others = append(others, t.Primitives)
	}
	return tlsanswer.SummariseWith(report.Trust, report.TLS, others)
}

// Readiness answers for a VNC server. Only its TLS types can use
// post-quantum key exchange, and a client may choose another type.
func (Subject) Readiness(report *netreport.Service) subject.Answer {
	types := report.VNC.SecurityTypes
	if len(types) == 0 {
		return subject.Answer{Answer: machinereport.ReadyUnknown, Why: "its security types could not be listed"}
	}
	if why := tlsNotRead(report); why != "" {
		return subject.Answer{Answer: machinereport.ReadyUnknown, Why: why}
	}
	if report.TLS == nil {
		return subject.Answer{Answer: machinereport.ReadyNo, Why: "no VNC security type offered has post-quantum key establishment"}
	}
	answered := tlsanswer.Answer(report.Trust, report.TLS)
	others := []string{}
	for _, t := range vncreport.OtherWays(types) {
		others = append(others, t.Name)
	}
	if answered.Answer == machinereport.ReadyYes && len(others) > 0 {
		return subject.Answer{Answer: machinereport.ReadyPartly, Why: answered.Why + ", but also offers without it: " + strings.Join(others, ", ")}
	}
	return answered
}

// Draw writes a VNC server's report: one set of summary lines and findings
// covering its security types and its TLS (if it offers TLS), then the
// security types, then the TLS sections.
func (s Subject) Draw(report *netreport.Service, v *judgement.Report, all subject.Verdicts, d subject.Drawing) {
	vnc, tlsReport := report.VNC, report.TLS
	tlsVerdicts := all.Of(tls.Name)
	layout.TLSIdentity(d, tlsReport, [][]string{{"VNC protocol version:", "RFB " + vnc.ProtocolVersion}})
	d.Summary(s.Summary(report))

	// The VNC and TLS findings, notes and problems together. The notes of
	// each part come with the policy's own for it.
	merged := &judgement.Report{Compliant: v.Compliant, NonCompliant: v.NonCompliant, NotCovered: v.NotCovered, NotJudged: v.NotJudged}
	notes := append(append([]string{}, vnc.Notes...), v.Notes...)
	problems := vnc.Problems
	if tlsReport != nil {
		merged.Compliant = append(append(judgement.Findings{}, v.Compliant...), tlsVerdicts.Compliant...)
		merged.NonCompliant = append(append(judgement.Findings{}, v.NonCompliant...), tlsVerdicts.NonCompliant...)
		merged.NotCovered = append(append([]string{}, v.NotCovered...), tlsVerdicts.NotCovered...)
		merged.NotJudged = append(append([]string{}, v.NotJudged...), tlsVerdicts.NotJudged...)
		notes = append(append(notes, tlsReport.Notes...), tlsVerdicts.Notes...)
		problems = append(append([]string{}, problems...), tlsReport.Problems...)
	}
	d.Findings(merged, problems)

	d.Section("SECURITY TYPES", "")
	// The key size has a column only if a type has a key.
	sized := slices.ContainsFunc(vnc.SecurityTypes, vncreport.TypeReport.HasKey)
	rows := [][]string{}
	for _, t := range vnc.SecurityTypes {
		judged := v.Of(vncreport.PartSecurityType, t.Name)
		size, verdict := TypeCells(t, judged, tlsReport != nil, d)
		if vncreport.UsesScannedTLS(t) && tlsReport != nil && judged.Classification == "" {
			verdict = "see the TLS sections below"
		}
		row := []string{t.Name, size, verdict}
		if !sized {
			row = []string{t.Name, verdict}
		}
		rows = append(rows, row)
	}
	columns := []string{"NAME", "KEY SIZE", d.VerdictColumn()}
	if !sized {
		columns = []string{"NAME", d.VerdictColumn()}
	}
	d.NamedTable(2, columns, rows)

	if tlsReport != nil {
		layout.VNCDetails(d, tlsReport, tlsVerdicts)
	}
	d.Problems(problems)
	d.Notes(notes, nil)
}

// TypeCells are a security type's key size ("" if it has no key) and its verdict, for a table. judged
// is the policy's verdict, if it has one; tlsRead says whether the scan read the server's TLS.
//
// VeNCrypt and its certificate subtypes (260 to 262) are judged by the TLS that was read; anything
// else without a verdict is not assessed.
func TypeCells(t vncreport.TypeReport, judged judgement.Verdict, tlsRead bool, d subject.Drawing) (size, verdict string) {
	switch {
	case t.KeyBits > 0:
		size = itoa(int(t.KeyBits)) + " bits"
	case t.HasKey():
		size = "not known"
	}
	switch {
	case judged.Classification != "":
		verdict = d.VerdictCell(judged)
	case vncreport.UsesScannedTLS(t) && !tlsRead:
		verdict = d.NotAssessed("its TLS was not read")
	case t.Plain():
		verdict = d.NotAssessed("no cryptography")
	default:
		verdict = d.NotAssessed("")
	}
	return size, verdict
}

// AddToCBOM adds a protocol component for VNC, which lists the security
// types as properties and points at the RSA keys and Diffie-Hellman groups
// the server revealed, then the components of its TLS report, if it has
// one.
func (Subject) AddToCBOM(report *netreport.Service, b subject.CBOM) {
	vnc := report.VNC
	if len(vnc.SecurityTypes) > 0 {
		b.AddProtocol(Component(vnc))
	}
	b.AddNotes(vnc.Notes, vnc.Problems)
	if report.TLS != nil {
		b.AddTLS(report.TLS, subject.TLSMode{})
		b.AddNotes(report.TLS.Notes, report.TLS.Problems)
	}
}

// Component is a VNC server for the CBOM: its security types as properties, and the cryptography they use.
func Component(vnc *vncreport.Report) subject.ProtocolComponent {
	assets := []subject.Asset{}
	properties := []subject.Property{}
	for _, t := range vnc.SecurityTypes {
		properties = append(properties, subject.Property{Name: "hordwise:vnc-security-type", Value: t.Name})
		if t.ID == int(vncreport.TypePassword) && !t.Subtype {
			assets = append(assets, subject.Algorithm{Name: "DES", Role: subject.Encryption, Primitives: t.Cryptography()})
		}
		if t.ID == int(vncreport.TypeAppleSRP) && !t.Subtype { // its group is sent only after a user name
			name := "SRP (VNC " + t.Name + ")"
			assets = append(assets, subject.Algorithm{Ref: "algorithm:vnc:" + name, Name: name, Role: subject.KeyEstablishment, Primitives: t.Cryptography()})
		}
		if t.KeyBits == 0 {
			continue
		}
		name := "RSA-" + itoa(int(t.KeyBits)) + " (VNC " + t.Name + ")"
		if t.ID == int(vncreport.TypeApple) {
			name = "Diffie-Hellman " + itoa(int(t.KeyBits)) + " bits (VNC)"
		}
		assets = append(assets, subject.Algorithm{Ref: "algorithm:vnc:" + name, Name: name, Role: subject.KeyEstablishment, Primitives: t.Cryptography()})
	}
	return subject.ProtocolComponent{
		Ref:        "protocol:VNC",
		Name:       "VNC (RFB " + vnc.ProtocolVersion + ")",
		Kind:       "other",
		Properties: properties,
		Assets:     assets,
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
