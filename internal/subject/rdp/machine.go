package rdp

// This file is what the settings of a Windows machine let a client use to connect to its Remote
// Desktop. Reading them is package collectors/rdp.
//
// The TLS of Remote Desktop is SChannel's, whose own settings and answers cover it. What its own
// encryption means for recorded traffic is a finding here, and has no part in the machine's answers
// about readiness, as those are about TLS, SSH and VPNs.

import (
	"strconv"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/rdpreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// about is what the findings call it.
const about = "Remote Desktop"

// Machine is a Windows machine's Remote Desktop as a subject. It holds nothing.
type Machine struct{}

var (
	_ subject.Host      = Machine{}
	_ subject.Sectioned = Machine{}
	_ subject.Showing   = Machine{}
)

func (Machine) Name() string { return Name }

// Section puts it with the platforms: its own encryption is neither TLS nor SSH.
func (Machine) Section() subject.Section { return subject.SectionPlatforms }

// Shown says which findings the section shows with their verdicts.
func (Machine) Shown() subject.Shown { return subject.Shown{Starts: []string{about + ":"}} }

// ReadinessAnswer is empty, and Readiness gives no parts (see above).
func (Machine) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Machine) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

func (Machine) Present(report *machinereport.Report) bool { return report.RemoteDesktop != nil }

// Judge classifies what Remote Desktop's own encryption uses, if the settings allow it.
func (Machine) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	settings := report.RemoteDesktop
	if len(settings.Ciphers) == 0 {
		return
	}
	verdict := judgeKeyTransport(0, c)
	f.Judge(rdpreport.PartKeyTransport, rdpreport.KeyTransport, verdict)
	f.NoteAbout(about, "allows "+rdpreport.KeyTransport, verdict)
	for _, cipher := range settings.Ciphers {
		verdict, _ := judgeCipher(cipher, c)
		f.Judge(rdpreport.PartCipher, cipher.Name, verdict)
		f.NoteAbout(about, "allows cipher "+cipher.Name, verdict)
	}
}

// Draw shows the settings, and the ciphers that can take the place of TLS.
func (Machine) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	settings := report.RemoteDesktop
	d.Heading("REMOTE DESKTOP")
	d.Explain("Remote Desktop uses TLS, and also has an older and weaker encryption of its own. This section shows which of them the settings let a client use. " +
		"Its TLS is Windows' own (SChannel), which has a section in this report.")
	encryption := "TLS"
	switch {
	case len(settings.Ciphers) > 0 && settings.TLS:
		encryption = "TLS or its own, as the client chooses"
	case len(settings.Ciphers) > 0:
		encryption = "its own, without TLS"
	}
	d.Table(4, [][]string{
		{"Port:", strconv.Itoa(settings.Port)},
		{"Encryption:", encryption},
		{"Login before connecting (NLA):", d.YesNo(settings.LoginFirst)},
	})
	if len(settings.Ciphers) == 0 {
		return
	}
	d.Subheading("Remote Desktop's own encryption")
	d.NamedTable(4, []string{"KEY ESTABLISHMENT", d.VerdictColumn()}, [][]string{{rdpreport.KeyTransport, d.VerdictCell(v.Of(rdpreport.PartKeyTransport, rdpreport.KeyTransport))}})
	drawCiphers(4, settings.Ciphers, v, d)
}

// AddToCBOM adds a component for Remote Desktop's own encryption, if the settings allow it.
func (Machine) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	if len(report.RemoteDesktop.Ciphers) == 0 {
		return
	}
	made := component("protocol:rdp", "Remote Desktop's own encryption", report.RemoteDesktop.Ciphers, 0)
	made.Properties = append(made.Properties, subject.Property{Name: "hordwise:source", Value: "Windows' registry"})
	b.AddProtocol(made)
}
