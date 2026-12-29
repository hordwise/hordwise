// Package pptp judges, summarises, draws and exports what was found of a PPTP VPN
// server (see package subject). Package scan/protocols/pptp finds it, and explains
// PPTP.
package pptp

import (
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/netreport"
	"github.com/dernspur/dernspur/internal/data/report/pptpreport"
	"github.com/dernspur/dernspur/internal/subject"
)

// Name is the subject's name: the key of its verdicts in the JSON.
const Name = "pptp"

// algorithmName is the name the PPTP result is classified under, and the
// name to use for it in a policy file's "algorithms" part.
const algorithmName = "PPTP"

// Subject is PPTP as a subject. It holds nothing: every method works on
// the report it is given.
type Subject struct{}

var (
	_ subject.Server    = Subject{}
	_ subject.Scannable = Subject{}
)

func (Subject) Name() string { return Name }

func (Subject) Present(report *netreport.Service) bool { return report.PPTP != nil }

// The protocol: how a PPTP server is found and scanned.

func (Subject) Protocol() string         { return "pptp" }
func (Subject) Service(string) string    { return "PPTP VPN" }
func (Subject) UDPPorts() []string       { return nil }
func (Subject) Ports() []string          { return []string{"1723"} }
func (Subject) Greeting() string         { return "" }
func (Subject) AlgorithmNames() []string { return []string{algorithmName} }

// Judge classifies PPTP itself, the one thing to classify, if a server was
// found.
func (Subject) Judge(report *netreport.Service, c subject.Classifier, f subject.ServerFindings) {
	if !report.PPTP.ServerDetected {
		return
	}
	verdict := c.Classify(Subject{}.Protocol(), algorithmName, report.PPTP.Primitives)
	f.Judge(pptpreport.PartPPTP, pptpreport.ItemPPTP, verdict)
	f.Note("VPN protocol", algorithmName, verdict)
}

// Summary says that PPTP has no post-quantum key exchange, once a server
// has been found.
func (Subject) Summary(report *netreport.Service) subject.Summary {
	if !report.PPTP.ServerDetected {
		return judgement.UnknownSummary("no PPTP server answered")
	}
	return report.Trust.Summarise(judgement.Line{State: judgement.NoPQ, Reason: "PPTP has no post-quantum key establishment"}, judgement.Line{})
}

// Readiness: PPTP has no post-quantum key exchange at all.
func (Subject) Readiness(report *netreport.Service) subject.Answer {
	if !report.PPTP.ServerDetected {
		return subject.Answer{Answer: machinereport.ReadyUnknown, Why: "no PPTP server answered"}
	}
	return subject.Answer{Answer: machinereport.ReadyNo, Why: "PPTP has no post-quantum key establishment"}
}

// Draw writes the PPTP report: the summary lines, the section about the
// server, then the notes and problems.
func (Subject) Draw(report *netreport.Service, v *judgement.Report, _ subject.Verdicts, d subject.Drawing) {
	pptp := report.PPTP
	d.Summary(Subject{}.Summary(report))
	d.Findings(v, pptp.Problems)

	d.Section("PPTP VPN SERVER", "This section shows what the PPTP server said about itself, and what protects connections to it.")
	rows := [][]string{
		{"Server found:", d.YesNo(pptp.ServerDetected)},
		{"Server reply:", pptp.ServerReply},
	}
	if pptp.ServerDetected {
		rows = append(rows,
			[]string{"Protocol version:", pptp.ProtocolVersion},
			[]string{"Host name:", d.NoneIfEmpty(pptp.HostName)},
			[]string{"Vendor:", d.NoneIfEmpty(pptp.Vendor)},
			[]string{"Firmware revision:", d.NoneIfEmpty(pptp.FirmwareRevision)},
			[]string{"Security:", pptp.Security + d.VerdictSuffix(v.Of(pptpreport.PartPPTP, pptpreport.ItemPPTP))})
	}
	d.Table(2, rows)

	d.Notes(pptp.Notes, v)
	d.Problems(pptp.Problems)
}

// AddToCBOM adds a protocol component for PPTP, if a server was found.
// PPTP has no public-key algorithms, so the component points at nothing;
// it is there so the inventory lists the server. The CBOM has no protocol
// type for PPTP, so it is "other".
func (Subject) AddToCBOM(report *netreport.Service, b subject.CBOM) {
	pptp := report.PPTP
	if pptp.ServerDetected {
		properties := []subject.Property{{Name: "dernspur:server-reply", Value: pptp.ServerReply}}
		for _, detail := range []struct{ name, value string }{
			{"dernspur:host-name", pptp.HostName},
			{"dernspur:vendor", pptp.Vendor},
			{"dernspur:firmware-revision", pptp.FirmwareRevision},
		} {
			if detail.value != "" {
				properties = append(properties, subject.Property{Name: detail.name, Value: detail.value})
			}
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:         "protocol:pptp",
			Name:        "PPTP",
			Description: pptp.Security,
			Kind:        "other",
			Version:     pptp.ProtocolVersion,
			Properties:  properties,
		})
	}
	b.AddNotes(pptp.Notes, pptp.Problems)
}

// Incomplete is what the PPTP scan could not cover.
func (Subject) Incomplete(report *netreport.Service) []string {
	if report.PPTP == nil {
		return nil
	}
	return report.PPTP.Incomplete
}
