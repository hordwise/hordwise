// Package rustdesk has the two subjects (see package subject) about RustDesk, which shows and controls
// the screen of a computer: a service, as a network scan finds it (this file), and what a machine has of
// it (machine.go). The scans are in packages scan/protocols/rustdesk and scan/host/collectors/rustdesk.
package rustdesk

import (
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Name is the name of both subjects: the key of their verdicts in the JSON, and the protocol's name in a
// policy file and with --protocol.
const Name = "rustdesk"

// directAccessProperty is the CBOM's property for direct IP access that is on.
const directAccessProperty = "hordwise:rustdesk-direct-access"

// Server is a RustDesk service as a subject. It holds nothing: every method works on the report it is
// given.
type Server struct{}

var (
	_ subject.Server      = Server{}
	_ subject.OwnProtocol = Server{}
)

func (Server) Name() string { return Name }

func (Server) Present(report *netreport.Service) bool { return report.RustDesk != nil }

// Its protocol. A policy has no names to have rules for, as neither kind of service shows any
// cryptography.

func (Server) Protocol() string         { return Name }
func (Server) AlgorithmNames() []string { return []string{} }

// Judge has nothing to classify. The lack of encryption is no finding, as with VNC: the summary says it.
func (Server) Judge(*netreport.Service, subject.Classifier, subject.ServerFindings) {}

// What the summary and the readiness answer both say.
const (
	notDetected = "no RustDesk service answered"
	unencrypted = "direct IP access is not encrypted"
	agreedLater = "the computers that use it agree the encryption between themselves"
)

// Summary says that anyone can read the traffic of direct IP access.
func (Server) Summary(report *netreport.Service) subject.Summary {
	switch report.RustDesk.Kind {
	case rustdeskreport.KindComputer:
		return report.Trust.Summarise(judgement.Line{State: judgement.NoPQ, Reason: unencrypted}, judgement.Line{})
	case rustdeskreport.KindServer:
		return report.Trust.Summarise(judgement.Line{State: judgement.NotApplicable, Reason: agreedLater}, judgement.Line{})
	}
	return judgement.UnknownSummary(notDetected)
}

// Readiness is the same.
func (Server) Readiness(report *netreport.Service) subject.Answer {
	switch report.RustDesk.Kind {
	case rustdeskreport.KindComputer:
		return subject.Answer{Answer: machinereport.ReadyNo, Why: unencrypted}
	case rustdeskreport.KindServer:
		return subject.Answer{Answer: machinereport.ReadyNotApplicable, Why: agreedLater}
	}
	return subject.Answer{Answer: machinereport.ReadyUnknown, Why: notDetected}
}

// Draw writes the report: the summary lines, the findings, and what the service is.
func (Server) Draw(report *netreport.Service, v *judgement.Report, _ subject.Verdicts, d subject.Drawing) {
	service := report.RustDesk
	d.Summary(Server{}.Summary(report))
	d.Findings(v, service.Problems)
	switch service.Kind {
	case rustdeskreport.KindComputer:
		d.Section("RUSTDESK", "This computer accepts RustDesk connections straight to its address (direct IP access). RustDesk does not encrypt them, "+
			"which means that anyone on the way can see the screen and what is typed. Its sessions through a RustDesk server are encrypted, and a network scan cannot see them.")
	case rustdeskreport.KindServer:
		d.Section("RUSTDESK", "This is a RustDesk server, through which computers find each other. The two computers of a session agree the encryption between themselves, "+
			"and a network scan cannot see it. To see what protects a computer's sessions, run `hordwise host` on that computer.")
	}
	d.Problems(service.Problems)
	d.Notes(service.Notes, v)
}

// AddToCBOM adds a protocol component for the service, which says whether its traffic is unencrypted.
func (Server) AddToCBOM(report *netreport.Service, b subject.CBOM) {
	service := report.RustDesk
	if service.ServerDetected {
		made := subject.ProtocolComponent{Ref: "protocol:rustdesk", Name: "RustDesk server", Kind: "other", Assets: []subject.Asset{}, Properties: []subject.Property{}}
		if service.Kind == rustdeskreport.KindComputer {
			made.Name = "RustDesk direct IP access"
			made.Properties = append(made.Properties, subject.Property{Name: directAccessProperty, Value: "not encrypted"})
		}
		b.AddProtocol(made)
	}
	b.AddNotes(service.Notes, service.Problems)
}
