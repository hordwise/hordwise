// Package nodejs is the subject (see package subject) of the options that running
// Node.js programs were given, in NODE_OPTIONS or on their command line. Node.js's own TLS library is one of the
// libraries, and a configuration file for it one of OpenSSL's settings; here is the
// option that switches TLS 1.3 off, and ML-KEM with it, for a program that does not
// choose its own versions.
//
// Tried with Node.js 22.22.1 and 24.24.0, as a server and as a client:
//
//   - "--tls-max-v1.2" leaves TLS 1.2 as the highest;
//   - "--tls-max-v1.3" as well undoes it, whichever comes first, and so does
//     "--no-tls-max-v1.2" after it;
//   - a value changes nothing: "--tls-max-v1.2=false" is the same;
//   - "--tls-cipher-list" changes nothing here, even without a TLS 1.3 suite.
//
// The command line has the same options, which count after those of NODE_OPTIONS.
package nodejs

import (
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Name is the subject's name.
const Name = "nodejs"

// Subject holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Stacked   = Subject{}
	_ subject.Described = Subject{}
)

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *machinereport.Report) bool { return len(report.NodePrograms) > 0 }

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// Stacks gives a part for each program.
func (Subject) Stacks(report *machinereport.Report) []subject.StackPart {
	parts := []machinereport.PQPart{}
	for _, p := range report.NodePrograms {
		what := "Node.js options"
		if p.Container != "" {
			what += " in " + p.Container
		}
		where := "in `NODE_OPTIONS`"
		if p.OnCommandLine {
			where = "on its command line"
		}
		parts = append(parts, machinereport.PQPart{Protocol: machinereport.AnswerTLS, Name: "Node.js options", What: what, Path: p.Path, Item: p.Container,
			PostQuantum: machinereport.ReadyNo,
			Why: "started with `" + p.Option + "` " + where + ", which switches TLS 1.3 off, which post-quantum key establishment needs, for programs that do not set their own" +
				subject.ToFix(report.Trust, "take it out")})
	}
	return subject.OfKind(machinereport.KindSetting, subject.Settings(parts))
}

// Shown says no findings are its own.
func (Subject) Shown() subject.Shown { return subject.Shown{} }

// Judge has nothing to classify.
func (Subject) Judge(*machinereport.Report, subject.Classifier, subject.HostFindings) {}

// Draw writes nothing: the programs are rows of the Settings table.
func (Subject) Draw(*machinereport.Report, *judgement.Report, *machinereport.PQReadiness, subject.Drawing) {
}

// AddToCBOM adds no component: see MachineProperties.
func (Subject) AddToCBOM(*machinereport.Report, subject.CBOM) {}

// MachineProperties gives a property of the machine for each program.
func (Subject) MachineProperties(report *machinereport.Report) []subject.Property {
	properties := []subject.Property{}
	for _, p := range report.NodePrograms {
		text := p.Path + ": " + p.Option
		if p.Container != "" {
			text += " in " + p.Container
		}
		properties = append(properties, subject.Property{Name: "hordwise:node-run-option", Value: text})
	}
	return properties
}
