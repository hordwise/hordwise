// Package smb is the subject (see package subject) of file sharing (SMB), by Windows or Samba: which
// versions the settings allow, by what each signs its messages with, and which ciphers.
//
// Reading the settings is package collectors/smb. SMB has no public-key cryptography of its own,
// and has no part in the answers about post-quantum readiness. (SMB over QUIC has TLS's, which a
// scan of its port shows.)
//
// Whether encryption is required is shown and not judged. SMB works without it, and whether to
// use it is a matter of security in general, not of which cryptography is used.
package smb

import (
	"reflect"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Name is the subject's name.
const Name = "smb"

// What the findings call the two sides of Windows, and Samba.
const (
	sharing = "Windows file sharing (SMB)"
	using   = "Windows' use of shared files (SMB)"
	samba   = "Samba file sharing (SMB)"
)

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
func (Subject) Shown() subject.Shown {
	return subject.Shown{Starts: []string{sharing + ":", using + ":", samba + ":"}}
}

// ReadinessAnswer is empty, and Readiness gives no parts: there is no public key.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

func (Subject) Present(report *machinereport.Report) bool { return len(report.SMB) > 0 }

// called is what the findings and the CBOM call a side.
func called(side smbreport.Side) string {
	switch {
	case side.Software == smbreport.Samba:
		return samba
	case side.Server:
		return sharing
	}
	return using
}

// Judge classifies each version by what signs its messages, and each cipher.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, side := range report.SMB {
		about := called(side)
		for _, v := range side.Versions {
			verdict := c.Classify(subject.ProtocolMachine, v.Name, v.Primitives)
			f.Judge(smbreport.PartVersion, v.Name, verdict)
			f.NoteAbout(about, "allows "+v.Name, verdict)
		}
		for _, cipher := range side.Ciphers {
			verdict := c.Classify(subject.ProtocolMachine, cipher.Name, cipher.Primitives)
			f.Judge(smbreport.PartCipher, cipher.Name, verdict)
			f.NoteAbout(about, "allows cipher "+cipher.Name, verdict)
		}
	}
}

// Draw shows each side, or the two as one if they allow the same.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	d.Heading("FILE SHARING (SMB)")
	d.Explain("SMB is how Windows shares files, and Samba does the same on other systems. This section lists the versions and ciphers that the settings allow. " +
		"SMB can sign its messages, which shows that nobody has changed them, and it can encrypt them. " +
		"It uses no public-key cryptography of its own, which is what a quantum computer could break.")
	if sides := report.SMB; len(sides) == 2 && same(sides[0], sides[1]) {
		draw(sides[0], "Sharing this machine's files, and using those of other machines", v, d)
		return
	}
	for _, side := range report.SMB {
		title := "Using files that other machines share"
		if side.Server {
			title = "Sharing this machine's files"
		}
		draw(side, title, v, d)
	}
}

// same says whether two sides allow the same.
func same(a, b smbreport.Side) bool {
	a.Server = b.Server
	return reflect.DeepEqual(a, b)
}

func draw(side smbreport.Side, title string, v *judgement.Report, d subject.Drawing) {
	d.Subheading(title)
	encryption := "not required for every connection"
	if side.EncryptionRequired {
		encryption = "required for every connection"
	}
	if len(side.Ciphers) == 0 {
		encryption = "not possible with the versions and ciphers allowed"
	}
	rows := [][]string{{"Encryption:", encryption}}
	if side.File != "" {
		rows = append([][]string{{"Samba's settings:", side.File}}, rows...)
	}
	d.Table(4, rows)

	drawVersions(4, side.Versions, v, d)
	if len(side.Ciphers) > 0 {
		drawCiphers(4, side.Ciphers, v, d)
	}
}

// drawVersions and drawCiphers write the tables that both kinds of report have.

func drawVersions(indent int, versions []settingreport.Algorithm, v *judgement.Report, d subject.Drawing) {
	rows := [][]string{}
	for _, version := range versions {
		rows = append(rows, []string{version.Name, strings.Join(version.Primitives, ", "), d.VerdictCell(v.Of(smbreport.PartVersion, version.Name))})
	}
	d.NamedTable(indent, []string{"VERSION", "SIGNS WITH", d.VerdictColumn()}, rows)
}

func drawCiphers(indent int, ciphers []settingreport.Algorithm, v *judgement.Report, d subject.Drawing) {
	rows := [][]string{}
	for _, cipher := range ciphers {
		rows = append(rows, []string{cipher.Name, d.VerdictCell(v.Of(smbreport.PartCipher, cipher.Name))})
	}
	d.NamedTable(indent, []string{"CIPHER", d.VerdictColumn()}, rows)
}

// AddToCBOM adds a component for each side, which points at its algorithms.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	for _, side := range report.SMB {
		ref, source := "protocol:smb:client", "Windows' registry"
		if side.Server {
			ref = "protocol:smb:server"
		}
		if side.File != "" {
			ref, source = ref+":"+side.File, side.File
		}
		made := component(ref, called(side), side.Versions, side.Ciphers)
		made.Properties = append(made.Properties, subject.Property{Name: "hordwise:source", Value: source})
		b.AddProtocol(made)
	}
}

// component is the CBOM's component for SMB, with the versions as properties.
func component(ref, name string, versions, ciphers []settingreport.Algorithm) subject.ProtocolComponent {
	assets := []subject.Asset{}
	properties := []subject.Property{}
	signing := map[string]bool{}
	for _, version := range versions {
		properties = append(properties, subject.Property{Name: "hordwise:smb-version", Value: version.Name})
		for _, algorithm := range version.Primitives {
			if signing[algorithm] {
				continue
			}
			signing[algorithm] = true
			role := subject.MAC
			if algorithm == "MD5" {
				role = subject.Hash // SMB 1 hashes its key and the message together
			}
			assets = append(assets, subject.Algorithm{Name: algorithm, Role: role, Primitives: []string{algorithm}})
		}
	}
	for _, cipher := range ciphers {
		assets = append(assets, subject.Algorithm{Name: cipher.Name, Role: subject.Encryption, Primitives: cipher.Primitives})
	}
	return subject.ProtocolComponent{Ref: ref, Name: name, Kind: "other", Properties: properties, Assets: assets}
}
