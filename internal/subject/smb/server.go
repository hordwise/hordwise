package smb

// This file is a file server found by a network scan (package scan/protocols/smb). What a Windows
// machine's own settings allow is in subject.go. Both judge the same things in the same way.

import (
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Server is a file server as a subject. It holds nothing: every method works on the report it is
// given.
type Server struct{}

var (
	_ subject.Server      = Server{}
	_ subject.OwnProtocol = Server{}
)

func (Server) Name() string { return Name }

func (Server) Present(report *netreport.Service) bool { return report.SMB != nil }

// Its protocol, and the names that a policy can have rules for.

func (Server) Protocol() string         { return Name }
func (Server) AlgorithmNames() []string { return smbreport.AllAlgorithmNames() }

// Judge classifies each version by what signs its messages, and each cipher.
func (Server) Judge(report *netreport.Service, c subject.Classifier, f subject.ServerFindings) {
	for _, v := range report.SMB.Versions {
		verdict := c.Classify(Name, v.Name, v.Primitives)
		f.Judge(smbreport.PartVersion, v.Name, verdict)
		f.Note("Protocol version", v.Name, verdict)
	}
	for _, cipher := range report.SMB.Ciphers {
		verdict := c.Classify(Name, cipher.Name, cipher.Primitives)
		f.Judge(smbreport.PartCipher, cipher.Name, verdict)
		f.Note("Cipher", cipher.Name, verdict)
	}
}

// whyNot is why the question of key establishment does not arise.
const whyNot = "SMB has no public-key cryptography of its own. Its keys come from the login"

// notRead is why nothing is known of a server, or "".
func notRead(report *smbreport.Report) string {
	switch {
	case !report.ServerDetected:
		return "no file server answered"
	case len(report.Versions) == 0:
		return "the server accepted none of the versions offered"
	}
	return ""
}

// Summary says that there is no key establishment to judge.
func (Server) Summary(report *netreport.Service) subject.Summary {
	if why := notRead(report.SMB); why != "" {
		return judgement.UnknownSummary(why)
	}
	return report.Trust.Summarise(judgement.Line{State: judgement.NotApplicable, Reason: whyNot}, judgement.Line{})
}

// Readiness is the same.
func (Server) Readiness(report *netreport.Service) subject.Answer {
	if why := notRead(report.SMB); why != "" {
		return subject.Answer{Answer: machinereport.ReadyUnknown, Why: why}
	}
	return subject.Answer{Answer: machinereport.ReadyNotApplicable, Why: whyNot}
}

// Draw writes the report: the summary lines, the findings, and the two tables.
func (Server) Draw(report *netreport.Service, v *judgement.Report, _ subject.Verdicts, d subject.Drawing) {
	smb := report.SMB
	d.Summary(Server{}.Summary(report))
	d.Findings(v, smb.Problems)
	if len(smb.Versions) > 0 {
		d.Section("SMB VERSIONS", "This section lists the versions that the server accepts, and the algorithms that can sign the messages of each. "+
			"Signing shows that nobody has changed a message.")
		drawVersions(2, smb.Versions, v, d)
		d.Section("CIPHERS", "This section lists the ciphers that the server accepts. SMB works without encryption too.")
		drawCiphers(2, smb.Ciphers, v, d)
	}
	d.Problems(smb.Problems)
	d.Notes(smb.Notes, v)
}

// AddToCBOM adds a protocol component for the server, which points at its algorithms.
func (Server) AddToCBOM(report *netreport.Service, b subject.CBOM) {
	smb := report.SMB
	if smb.ServerDetected {
		b.AddProtocol(component("protocol:smb", "SMB", smb.Versions, smb.Ciphers))
	}
	b.AddNotes(smb.Notes, smb.Problems)
}
