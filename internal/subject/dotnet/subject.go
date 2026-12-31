// Package dotnet is the .NET Framework settings subject (see package
// subject): the two registry values that decide which TLS versions .NET
// Framework programs use. Programs use SChannel, but an old one picks the
// TLS versions itself, and so never uses TLS 1.3, where ML-KEM is, unless the
// machine says otherwise (package data/dotnetrules). The programs themselves, found by
// the disk search, are in package dotnetprog.
//
// This package works only from the report, so a saved one is judged in the same
// way: which programs the settings limit, the readiness parts, the
// .NET FRAMEWORK section of the report and its property on the machine's CBOM
// component (this file). Reading the registry is in
// scan/host/collectors/dotnet.
package dotnet

import (
	"fmt"
	"strings"

	"github.com/hordwise/hordwise/internal/data/dotnetrules"
	"github.com/hordwise/hordwise/internal/data/report/dotnetreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Name is the subject's name.
const Name = "dotnet_framework"

// Subject is the .NET Framework's settings as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Stacked   = Subject{}
	_ subject.Described = Subject{}
)

// Name is the subject's name. The .NET program finder needs what this subject
// collects, so the scan collects it before the disk search (see
// collecting.Needing in the scan).
func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer, which
// is worked out with the libraries' (see subject.Stacked).
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *machinereport.Report) bool { return report.DotNet != nil }

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// Judge does nothing: the settings have no rule of their own. What they mean
// for the programs is judged with the programs (package dotnetprog).
func (Subject) Judge(*machinereport.Report, subject.Classifier, subject.HostFindings) {}

// Stacks gives the .NET Framework's entries in the readiness summary. .NET
// programs use SChannel, which has its own entry, so only what stops them
// using its ML-KEM is listed.
func (Subject) Stacks(report *machinereport.Report) []subject.StackPart {
	d := report.DotNet
	if d == nil {
		return nil
	}
	parts := []machinereport.PQPart{}
	off := []string{}
	for _, s := range d.Settings {
		systemDefault, strong := s.InForce("", "")
		if s.Runtime == runtime4 && dotnetrules.LimitOf(d.Version, systemDefault, strong) == dotnetrules.AllPrograms {
			off = append(off, s.Programs)
		}
	}
	if len(off) > 0 {
		parts = append(parts, machinereport.PQPart{Protocol: machinereport.AnswerTLS, Name: ".NET Framework", Version: d.Version, What: ".NET Framework " + d.Version, PostQuantum: machinereport.ReadyNo, BySettings: true,
			Why: offReason(d) + " for " + strings.Join(off, " and ") + " programs, which means that they do not use TLS 1.3"})
	}
	if d.Version35 {
		parts = append(parts, machinereport.PQPart{Protocol: machinereport.AnswerTLS, Name: ".NET Framework", Version: "3.5", What: ".NET Framework 3.5", PostQuantum: machinereport.ReadyNo,
			Why: "its programs have no TLS 1.3"})
	}
	return subject.OfKind(machinereport.KindRuntime, subject.Settings(parts))
}

// offReason names the values that keep every program below TLS 1.3: before
// 4.8 the first is enough.
func offReason(d *dotnetreport.Framework) string {
	if dotnetrules.Older(d.Version, 8) {
		return "`SystemDefaultTlsVersions` is 0"
	}
	return "`SystemDefaultTlsVersions` and `SchUseStrongCrypto` are 0"
}

// Draw shows the .NET Framework's TLS settings.
func (Subject) Draw(report *machinereport.Report, _ *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	f := report.DotNet
	d.Heading(".NET FRAMEWORK")
	d.Explain("This section lists the settings that decide which TLS versions .NET Framework programs use.")
	versions := []string{}
	if f.Version != "" {
		versions = append(versions, f.Version)
	}
	if f.Version35 {
		versions = append(versions, "3.5")
	}
	d.Table(2, [][]string{{"Installed:", strings.Join(versions, ", ")}})

	// The settings of one runtime are one table, with a column for each kind of program.
	runtimes := []string{}
	byRuntime := map[string][]dotnetreport.Setting{}
	for _, s := range f.Settings {
		if byRuntime[s.Runtime] == nil {
			runtimes = append(runtimes, s.Runtime)
		}
		byRuntime[s.Runtime] = append(byRuntime[s.Runtime], s)
	}
	for _, runtime := range runtimes {
		title := "Programs that run on .NET Framework 4"
		if runtime != runtime4 {
			title = "Programs that run on .NET Framework 3.5"
		}
		d.Subheading(title)
		names := []string{"SETTING"}
		systemDefault, strong, effect := []string{"`SystemDefaultTlsVersions`"}, []string{"`SchUseStrongCrypto`"}, []string{"Effect"}
		for _, s := range byRuntime[runtime] {
			names = append(names, strings.ToUpper(s.Programs)+" PROGRAMS")
			systemDefault = append(systemDefault, shown(s.SystemDefaultTLSVersions, s.AppContextSystemDefault))
			strong = append(strong, shown(s.SchUseStrongCrypto, s.AppContextStrongCrypto))
			effect = append(effect, effectOf(f.Version, s))
		}
		d.NamedTable(4, names, [][]string{systemDefault, strong, effect})
	}
}

// runtime4 is the runtime of every 4.x version, and of the programs built for one.
const runtime4 = "v4.0.30319"

// shown is a setting's value: the registry's, or else the machine's AppContext switch.
func shown(value, appContext string) string {
	switch {
	case value != "":
		return value
	case appContext != "":
		return appContext + " (AppContext)"
	}
	return "not set"
}

// effectOf says what the two settings mean for the programs they are about. "By default",
// as a program's own .config file can say otherwise.
func effectOf(version string, s dotnetreport.Setting) string {
	if s.Runtime != runtime4 {
		return "these programs do not use TLS 1.3 or ML-KEM"
	}
	systemDefault, strong := s.InForce("", "")
	effect := map[dotnetrules.Limit]string{
		dotnetrules.NoPrograms:    "programs can use TLS 1.3 and ML-KEM, if SChannel allows them",
		dotnetrules.BuiltBefore46: "programs built for 4.5.2 or older do not use TLS 1.3 or ML-KEM by default",
		dotnetrules.BuiltBefore47: "programs built for 4.6.2 or older do not use TLS 1.3 or ML-KEM by default",
		dotnetrules.AllPrograms:   "programs do not use TLS 1.3 or ML-KEM by default",
	}[dotnetrules.LimitOf(version, systemDefault, strong)]
	if strong == "0" {
		effect += ". Weak cryptography is allowed in the connections that they make"
	}
	return effect
}

// AddToCBOM adds nothing of its own: the settings are properties of the
// machine's component (see MachineProperties).
func (Subject) AddToCBOM(*machinereport.Report, subject.CBOM) {}

// MachineProperties gives one property for each setting, for the machine's
// CBOM component.
func (Subject) MachineProperties(report *machinereport.Report) []subject.Property {
	properties := []subject.Property{}
	for _, s := range report.DotNet.Settings {
		text := fmt.Sprintf("%s, %s programs: SystemDefaultTlsVersions %q, SchUseStrongCrypto %q (empty = not set)",
			s.Runtime, s.Programs, s.SystemDefaultTLSVersions, s.SchUseStrongCrypto)
		if s.AppContextSystemDefault != "" || s.AppContextStrongCrypto != "" {
			text += fmt.Sprintf("; AppContext switches in their place: %q, %q", s.AppContextSystemDefault, s.AppContextStrongCrypto)
		}
		properties = append(properties, subject.Property{Name: "hordwise:dotnet-framework", Value: text})
	}
	return properties
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionPlatforms }
