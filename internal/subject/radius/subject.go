// Package radius is the subject (see package subject) of Windows' RADIUS server, Network Policy
// Server: how its policies let people log in to Wi-Fi, VPNs and network equipment.
//
// Reading the policies is package collectors/radius. The server's certificate is among the machine's
// (subject machinecerts), and the TLS that some methods work inside is SChannel's.
package radius

import (
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/radiusreport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Name is the subject's name.
const Name = "radius"

// about is what the findings call it.
const about = "RADIUS server (Network Policy Server)"

// Subject holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Sectioned = Subject{}
	_ subject.Showing   = Subject{}
)

func (Subject) Name() string { return Name }

// Section puts it with the platforms: it is neither TLS nor SSH.
func (Subject) Section() subject.Section { return subject.SectionPlatforms }

// Shown says which findings the section shows with their verdicts.
func (Subject) Shown() subject.Shown { return subject.Shown{Starts: []string{about + ":"}} }

// ReadinessAnswer is empty, and Readiness gives no parts: what a quantum computer could break is the
// TLS and the certificate, which other subjects answer for.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

func (Subject) Present(report *machinereport.Report) bool { return report.RADIUS != nil }

// Judge classifies each method of the policies that let people in, by the cryptography of its own.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, policy := range report.RADIUS.Policies {
		if !policy.Allows {
			continue
		}
		for _, method := range policy.Methods {
			if len(method.Primitives) == 0 {
				continue
			}
			verdict := c.Classify(subject.ProtocolMachine, method.Name, method.Primitives)
			f.Judge(radiusreport.PartMethod, method.Name, verdict)
			f.NoteAbout(about, "allows login with "+method.Name, verdict)
		}
	}
}

// Draw shows each policy.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	server := report.RADIUS
	d.Heading("RADIUS SERVER (NETWORK POLICY SERVER)")
	d.Explain("A RADIUS server decides who may log in to Wi-Fi, VPNs and network equipment. This section lists the policies of Windows' own, in the order that it tries them, " +
		"and the ways of logging in that each accepts.")
	d.Table(4, [][]string{{"Settings:", server.File}})
	if len(server.Policies) == 0 {
		d.NoteAt(4, "No network policy is switched on, which means that nobody can log in through this server.")
	}
	for _, policy := range server.Policies {
		d.Subheading(policy.Name)
		if !policy.Allows {
			d.Table(4, [][]string{{"Access:", "refused, unless the user's own account allows it"}, {"Login:", names(policy.Methods)}})
			continue
		}
		rows := [][]string{{"Access:", "allowed"}}
		for _, method := range policy.Methods {
			if !radiusreport.UsesTLS(method.Name) {
				continue
			}
			chosen := "none chosen in the policy"
			if len(policy.Certificates) > 0 {
				chosen = "thumbprint " + strings.Join(policy.Certificates, ", ")
			}
			rows = append(rows, []string{"Certificate:", chosen})
			break
		}
		d.Table(4, rows)
		drawMethods(policy.Methods, v, d)
	}
}

// names lists the methods in one line.
func names(methods []settingreport.Algorithm) string {
	list := []string{}
	for _, method := range methods {
		list = append(list, method.Name)
	}
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, ", ")
}

func drawMethods(methods []settingreport.Algorithm, v *judgement.Report, d subject.Drawing) {
	rows := [][]string{}
	for _, method := range methods {
		verdict := d.NotAssessed("not known to Hordwise")
		switch {
		case len(method.Primitives) > 0:
			verdict = d.VerdictCell(v.Of(radiusreport.PartMethod, method.Name))
		case radiusreport.UsesTLS(method.Name):
			verdict = d.NotAssessed("it works inside Windows' TLS")
		case method.Name == radiusreport.NoLogin:
			verdict = d.NotAssessed("no cryptography")
		}
		rows = append(rows, []string{method.Name, verdict})
	}
	if len(rows) > 0 {
		d.NamedTable(4, []string{"LOGIN", d.VerdictColumn()}, rows)
	}
}

// AddToCBOM adds a component for the server, with the methods that let people in as properties. It
// points at the algorithms of those that have any.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	made := subject.ProtocolComponent{Ref: "protocol:radius", Name: about, Kind: "other", Assets: []subject.Asset{},
		Properties: []subject.Property{{Name: "hordwise:source", Value: report.RADIUS.File}}}
	seen := map[string]bool{}
	for _, policy := range report.RADIUS.Policies {
		for _, method := range policy.Methods {
			if !policy.Allows || seen[method.Name] {
				continue
			}
			seen[method.Name] = true
			made.Properties = append(made.Properties, subject.Property{Name: "hordwise:radius-login", Value: method.Name})
			for _, algorithm := range method.Primitives {
				if seen["algorithm "+algorithm] {
					continue
				}
				seen["algorithm "+algorithm] = true
				role := subject.Encryption
				if algorithm == "MD5" {
					role = subject.Hash
				}
				made.Assets = append(made.Assets, subject.Algorithm{Name: algorithm, Role: role, Primitives: []string{algorithm}})
			}
		}
	}
	b.AddProtocol(made)
}
