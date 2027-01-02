package citrix

// This file is what the settings of Citrix's agent on a Windows machine say about TLS. Reading them is
// package collectors/citrix.
//
// Its TLS is Windows' own (SChannel), which chooses the key establishment, and whose settings and answers
// cover that. That is why there is no part here in the machine's answers about readiness.

import (
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/citrixreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/layout"
	"github.com/hordwise/hordwise/internal/subject/schannel"
	"github.com/hordwise/hordwise/internal/subject/tls"
)

// about is what the findings call it.
const about = "Citrix"

// tlsProperty is the CBOM's property for whether TLS is on, and its versions.
const tlsProperty = "hordwise:citrix-tls"

// Machine is the settings of a machine's Citrix agent as a subject. It holds nothing.
type Machine struct{}

var (
	_ subject.Host      = Machine{}
	_ subject.Sectioned = Machine{}
	_ subject.Showing   = Machine{}
)

func (Machine) Name() string { return Name }

// Section puts it with the platforms, beside Remote Desktop.
func (Machine) Section() subject.Section { return subject.SectionPlatforms }

// Shown says which findings the section shows with their verdicts.
func (Machine) Shown() subject.Shown { return subject.Shown{Starts: []string{about + ":"}} }

// ReadinessAnswer is empty, and Readiness gives no parts (see above).
func (Machine) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Machine) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

func (Machine) Present(report *machinereport.Report) bool { return report.Citrix != nil }

// Judge classifies the versions and cipher suites that can be used. TLS 1.2 is a fallback if Citrix can use
// TLS 1.3, and Windows then prefers a post-quantum group.
func (Machine) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	settings := report.Citrix
	fallback := subject.NotFallback
	for _, version := range settings.Versions {
		if version.Name == "TLS 1.3" && report.SChannel != nil {
			fallback = schannel.FallbackOf(report.SChannel, c)
		}
	}
	judge := func(part, what string, items []settingreport.Algorithm, primitives func([]string) []string) {
		for _, item := range items {
			verdict := fallback.ClassifyTLS12(c, subject.ProtocolTLS, "", item.Name, primitives(item.Primitives))
			f.Judge(part, item.Name, verdict)
			f.NoteAbout(about, what+item.Name, layout.WithoutOwnName(verdict, item.Primitives))
		}
	}
	judge(citrixreport.PartVersion, "allows ", settings.Versions, func(p []string) []string { return p })
	judge(citrixreport.PartSuite, "allows cipher suite ", settings.CipherSuites, tls.SuitePrimitives)
}

// Draw shows the settings, and what Windows' own leave of them.
func (Machine) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	settings := report.Citrix
	d.Heading("CITRIX")
	d.Explain("This machine has Citrix's agent (the Virtual Delivery Agent), which shows its desktop or its programs to other computers. " +
		"This section shows whether the agent accepts TLS. Citrix's TLS is Windows' own (SChannel), which has a section in this report.")
	if !settings.TLS {
		d.Table(4, [][]string{{"TLS:", "off"}})
		d.NoteAt(4, ownEncryption+" Hordwise cannot tell which of them is in use.")
		return
	}
	d.Table(4, [][]string{
		{"TLS:", "on"},
		{"Port:", strconv.Itoa(settings.Port)},
		{"Oldest version set:", settings.Oldest},
		{"Cipher suites set:", settings.SuiteSet},
	})
	d.Subheading("What Citrix can use")
	d.NoteAt(4, "These are the versions and cipher suites that both Citrix's settings and Windows' allow.")
	for _, list := range []struct {
		heading, part string
		items         []settingreport.Algorithm
	}{
		{"VERSION", citrixreport.PartVersion, settings.Versions},
		{"CIPHER SUITE", citrixreport.PartSuite, settings.CipherSuites},
	} {
		rows := [][]string{}
		for _, item := range list.items {
			rows = append(rows, []string{item.Name, d.VerdictCell(layout.WithoutOwnName(v.Of(list.part, item.Name), item.Primitives))})
		}
		d.NamedTable(4, []string{list.heading, d.VerdictColumn()}, rows)
	}
}

// AddToCBOM adds a component that says whether TLS is on, with its versions and cipher suites.
func (Machine) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	settings := report.Citrix
	made := subject.ProtocolComponent{Ref: "protocol:citrix", Name: "Citrix desktop (ICA)", Kind: "other", Assets: []subject.Asset{},
		Properties: []subject.Property{{Name: "hordwise:source", Value: "Windows' registry"}}}
	value := "off"
	if settings.TLS {
		names := []string{}
		for _, version := range settings.Versions {
			names = append(names, version.Name)
		}
		value = "port " + strconv.Itoa(settings.Port) + ": " + strings.Join(names, ", ")
		made.Name, made.Kind = "Citrix desktop (TLS)", "tls"
		for _, suite := range settings.CipherSuites {
			made.CipherSuites = append(made.CipherSuites, subject.CipherSuite{Name: suite.Name, Primitives: suite.Primitives})
		}
	}
	made.Properties = append(made.Properties, subject.Property{Name: tlsProperty, Value: value})
	b.AddProtocol(made)
}
