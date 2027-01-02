// Package spice is SPICE without TLS as a subject (see package subject): the screen of a virtual
// machine, as a network scan finds it. Its port with TLS is an ordinary TLS service, which the TLS
// subject covers. The scan itself is in package scan/protocols/spice.
package spice

import (
	"strconv"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/spicereport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Name is the subject's name: the key of its verdicts in the JSON, and the protocol's name in a
// policy file and with --protocol.
const Name = "spice"

// Subject is SPICE as a subject. It holds nothing: every method works on the report it is given.
type Subject struct{}

var (
	_ subject.Server      = Subject{}
	_ subject.OwnProtocol = Subject{}
)

func (Subject) Name() string { return Name }

func (Subject) Present(report *netreport.Service) bool { return report.SPICE != nil }

// Its protocol, and the names that a policy can have rules for.

func (Subject) Protocol() string         { return Name }
func (Subject) AlgorithmNames() []string { return spicereport.AllAlgorithmNames() }

// Judge classifies each way to log in by its cryptography. SASL has none that the scan can see, and
// is not judged unless the policy has a rule for its name. The lack of encryption is no finding, as
// with VNC: the summary says it.
func (Subject) Judge(report *netreport.Service, c subject.Classifier, f subject.ServerFindings) {
	for _, login := range report.SPICE.Logins {
		verdict := c.ClassifyAs(Name, subject.UseKeyEstablishment, login.Name, login.Primitives)
		if len(login.Primitives) == 0 && verdict.Classification == judgement.NotCovered {
			continue
		}
		f.Judge(spicereport.PartLogin, login.Name, verdict)
		f.Note("Login", login.Name, verdict)
	}
}

// answer is the one answer that the summary and the readiness answer both give.
func answer(report *spicereport.Report) (known bool, why string) {
	switch {
	case !report.ServerDetected:
		return false, "no SPICE server answered"
	case len(report.Channels) == 0:
		return false, "the server accepted no connection"
	case !report.AcceptsUnencrypted():
		return false, "the server insists on TLS, which it has on another port"
	}
	return true, "the server accepts connections without encryption"
}

// Summary says that anyone can read the traffic, unless the server sent the scan to its TLS port.
func (Subject) Summary(report *netreport.Service) subject.Summary {
	known, why := answer(report.SPICE)
	if !known {
		return judgement.UnknownSummary(why)
	}
	return report.Trust.Summarise(judgement.Line{State: judgement.NoPQ, Reason: why}, judgement.Line{})
}

// Readiness is the same.
func (Subject) Readiness(report *netreport.Service) subject.Answer {
	known, why := answer(report.SPICE)
	if !known {
		return subject.Answer{Answer: machinereport.ReadyUnknown, Why: why}
	}
	return subject.Answer{Answer: machinereport.ReadyNo, Why: why}
}

// Draw writes the report: the summary lines, the findings, and the two tables.
func (Subject) Draw(report *netreport.Service, v *judgement.Report, _ subject.Verdicts, d subject.Drawing) {
	spice := report.SPICE
	d.Summary(Subject{}.Summary(report))
	d.Findings(v, spice.Problems)
	if len(spice.Channels) > 0 {
		d.Section("CONNECTIONS", "A SPICE client makes a connection for each part of the virtual machine that it uses. "+
			"This section shows which of them the server accepts without TLS, where anyone on the way can read them. Parts that the server did not answer for are left out.")
		rows := [][]string{}
		for _, channel := range spice.Channels {
			accepts := "refused: TLS is required"
			if channel.Unencrypted {
				accepts = "accepted"
			}
			rows = append(rows, []string{channel.Name, accepts})
		}
		d.NamedTable(2, []string{"CONNECTION", "WITHOUT TLS"}, rows)
	}
	if len(spice.Logins) > 0 {
		d.Section("LOGIN", "This section lists the ways to log in without TLS. A password is encrypted with an RSA key that the server sends. The rest of the traffic is not encrypted.")
		rows := [][]string{}
		for _, login := range spice.Logins {
			size := ""
			if login.Name == spicereport.Password && spice.RSAKeyBits > 0 {
				size = strconv.Itoa(int(spice.RSAKeyBits)) + " bits"
			}
			verdict := d.NotAssessed("its method is agreed later")
			if judged := v.Of(spicereport.PartLogin, login.Name); judged.Classification != "" {
				verdict = d.VerdictCell(judged)
			}
			rows = append(rows, []string{login.Name, size, verdict})
		}
		d.NamedTable(2, []string{"LOGIN", "KEY SIZE", d.VerdictColumn()}, rows)
	}
	d.Problems(spice.Problems)
	d.Notes(spice.Notes, v)
}

// AddToCBOM adds a protocol component for the server, which points at the key of its login.
func (Subject) AddToCBOM(report *netreport.Service, b subject.CBOM) {
	spice := report.SPICE
	if spice.ServerDetected {
		made := subject.ProtocolComponent{Ref: "protocol:spice", Name: "SPICE", Version: spice.Version, Kind: "other", Assets: []subject.Asset{}, Properties: []subject.Property{}}
		for _, channel := range spice.Channels {
			if channel.Unencrypted {
				made.Properties = append(made.Properties, subject.Property{Name: "hordwise:spice-unencrypted", Value: channel.Name})
			}
		}
		for _, login := range spice.Logins {
			made.Properties = append(made.Properties, subject.Property{Name: "hordwise:spice-login", Value: login.Name})
			if len(login.Primitives) == 0 {
				continue
			}
			key := "RSA (SPICE)"
			if spice.RSAKeyBits > 0 {
				key = "RSA-" + strconv.Itoa(int(spice.RSAKeyBits)) + " (SPICE)"
			}
			made.Assets = append(made.Assets, subject.Algorithm{Ref: "algorithm:spice:" + key, Name: key, Role: subject.KeyEstablishment, Primitives: login.Primitives})
		}
		b.AddProtocol(made)
	}
	b.AddNotes(spice.Notes, spice.Problems)
}
