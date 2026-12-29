// Package winhttp is the WinHTTP subject (see package subject): the
// protocol setting of WinHTTP, the Windows library that many installers,
// updaters, services and PowerShell scripts use for HTTPS. By default it
// lets Windows choose the TLS versions; if DefaultSecureProtocols is set,
// it limits them to the ones listed, and a list without TLS 1.3 means those
// programs never reach ML-KEM, whatever SChannel allows.
//
// This package works only from the report, so a saved one is judged in the same
// way: reading the registry is in scan/host/collectors/winhttp. The subject has
// no section of its own in the report: what it finds is a reason in the
// machine's TLS answer and a note.
package winhttp

import (
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/subject"
)

// Name is the subject's name.
const Name = "winhttp"

// Subject is WinHTTP's setting as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Stacked = Subject{}
)

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer, which
// is worked out with the libraries' (see subject.Stacked).
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *machinereport.Report) bool { return len(report.WinHTTP) > 0 }

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// Stacks gives WinHTTP's entries in the readiness summary: only a setting
// that keeps TLS 1.3 out is listed, as SChannel has its own entry.
func (Subject) Stacks(report *machinereport.Report) []subject.StackPart {
	parts := []machinereport.PQPart{}
	for _, s := range report.WinHTTP {
		if !s.AllowsTLS13 {
			parts = append(parts, machinereport.PQPart{Protocol: machinereport.AnswerTLS, Name: "WinHTTP", What: "WinHTTP (" + s.Programs + " programs)", PostQuantum: machinereport.ReadyNo, BySettings: true,
				Why: "DefaultSecureProtocols allows only " + strings.Join(s.Protocols, ", ") + ", so they do not use TLS 1.3"})
		}
	}
	return subject.Settings(parts)
}

// Judge does nothing: the setting has no rule of its own.
func (Subject) Judge(*machinereport.Report, subject.Classifier, subject.HostFindings) {}

// Draw writes nothing: WinHTTP has no section in the report.
func (Subject) Draw(*machinereport.Report, *judgement.Report, *machinereport.PQReadiness, subject.Drawing) {
}

// AddToCBOM adds nothing: WinHTTP's setting is not in the CBOM.
func (Subject) AddToCBOM(*machinereport.Report, subject.CBOM) {}
