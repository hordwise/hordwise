// Package citrix has the two subjects (see package subject) about Citrix, which shows a Windows desktop or
// program to another computer: a service, as a network scan finds it (this file), and the TLS settings of a
// machine that has Citrix's agent (machine.go). The scans are in packages scan/protocols/citrix and
// scan/host/collectors/citrix.
package citrix

import (
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Name is the name of both subjects: the key of their verdicts in the JSON, and the protocol's name in a
// policy file and with --protocol.
const Name = "citrix"

// ownEncryption is what neither kind of scan can see more of.
const ownEncryption = "Citrix has three ways of its own to protect a session. Basic is the usual one, and Citrix says that it can be decrypted. " +
	"SecureICA uses RC5 with a key agreed by Diffie-Hellman, and Secure HDX uses AES-256-GCM."

// Server is a Citrix service as a subject. It holds nothing: every method works on the report it is given.
type Server struct{}

var (
	_ subject.Server      = Server{}
	_ subject.OwnProtocol = Server{}
)

func (Server) Name() string { return Name }

func (Server) Present(report *netreport.Service) bool { return report.Citrix != nil }

// Its protocol. A policy has no names to have rules for, as the service shows no cryptography.

func (Server) Protocol() string         { return Name }
func (Server) AlgorithmNames() []string { return []string{} }

// Judge has nothing to classify.
func (Server) Judge(*netreport.Service, subject.Classifier, subject.ServerFindings) {}

// What the summary and the readiness answer both say.
const (
	notDetected = "no Citrix desktop answered"
	notVisible  = "this port does not use TLS, and a scan cannot see what protects a Citrix session"
)

// why is the reason that the answer is not known.
func why(report *netreport.Service) string {
	if report.Citrix.ServerDetected {
		return notVisible
	}
	return notDetected
}

// Summary says that the answer is not known: the session may have one of three kinds of encryption.
func (Server) Summary(report *netreport.Service) subject.Summary {
	return judgement.UnknownSummary(why(report))
}

// Readiness is the same.
func (Server) Readiness(report *netreport.Service) subject.Answer {
	return subject.Answer{Answer: machinereport.ReadyUnknown, Why: why(report)}
}

// Draw writes the report: the summary lines, the findings, and what the service is.
func (Server) Draw(report *netreport.Service, v *judgement.Report, _ subject.Verdicts, d subject.Drawing) {
	service := report.Citrix
	d.Summary(Server{}.Summary(report))
	d.Findings(v, service.Problems)
	if service.ServerDetected {
		d.Section("CITRIX", "This is a Citrix desktop, which shows its screen or its programs to another computer. This port does not use TLS. "+
			ownEncryption+" The service does not say which of them it uses.")
	}
	d.Problems(service.Problems)
	d.Notes(service.Notes, v)
}

// AddToCBOM adds a protocol component for the service.
func (Server) AddToCBOM(report *netreport.Service, b subject.CBOM) {
	if report.Citrix.ServerDetected {
		b.AddProtocol(subject.ProtocolComponent{Ref: "protocol:citrix", Name: "Citrix desktop (ICA)", Kind: "other", Assets: []subject.Asset{},
			Properties: []subject.Property{{Name: tlsProperty, Value: "not on this port"}}})
	}
	b.AddNotes(report.Citrix.Notes, report.Citrix.Problems)
}
