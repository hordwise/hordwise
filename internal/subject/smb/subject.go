// Package smb is the subject (see package subject) of Windows' file sharing, SMB: which versions
// its settings allow, by what each signs its messages with, and which ciphers.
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
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Name is the subject's name.
const Name = "smb"

// The parts of the report that have verdicts.
const (
	partVersion = "smb_version"
	partCipher  = "smb_cipher"
)

// What the findings call the two sides.
const (
	sharing = "Windows file sharing (SMB)"
	using   = "Windows' use of shared files (SMB)"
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
	return subject.Shown{Starts: []string{sharing + ":", using + ":"}}
}

// ReadinessAnswer is empty, and Readiness gives no parts: there is no public key.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

func (Subject) Present(report *machinereport.Report) bool { return len(report.SMB) > 0 }

// Judge classifies each version by what signs its messages, and each cipher.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, side := range report.SMB {
		about := using
		if side.Server {
			about = sharing
		}
		for _, v := range side.Versions {
			verdict := c.Classify(subject.ProtocolMachine, v.Name, v.Primitives)
			f.Judge(partVersion, v.Name, verdict)
			f.NoteAbout(about, "allows "+v.Name, verdict)
		}
		for _, cipher := range side.Ciphers {
			verdict := c.Classify(subject.ProtocolMachine, cipher.Name, cipher.Primitives)
			f.Judge(partCipher, cipher.Name, verdict)
			f.NoteAbout(about, "allows cipher "+cipher.Name, verdict)
		}
	}
}

// Draw shows each side, or the two as one if they allow the same.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	d.Heading("FILE SHARING (SMB)")
	d.Explain("Windows shares files with SMB. This section lists the versions and ciphers that its settings allow. " +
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
	d.Table(4, [][]string{{"Encryption:", encryption}})

	rows := [][]string{}
	for _, version := range side.Versions {
		rows = append(rows, []string{version.Name, strings.Join(version.Primitives, ", "), d.VerdictCell(v.Of(partVersion, version.Name))})
	}
	d.NamedTable(4, []string{"VERSION", "SIGNS WITH", d.VerdictColumn()}, rows)

	if len(side.Ciphers) == 0 {
		return
	}
	rows = [][]string{}
	for _, cipher := range side.Ciphers {
		rows = append(rows, []string{cipher.Name, d.VerdictCell(v.Of(partCipher, cipher.Name))})
	}
	d.NamedTable(4, []string{"CIPHER", d.VerdictColumn()}, rows)
}

// AddToCBOM adds a component for each side, which points at its algorithms.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	for _, side := range report.SMB {
		ref, name := "protocol:smb:client", using
		if side.Server {
			ref, name = "protocol:smb:server", sharing
		}
		assets := []subject.Asset{}
		properties := []subject.Property{{Name: "hordwise:source", Value: "Windows' registry"}}
		signing := map[string]bool{}
		for _, version := range side.Versions {
			properties = append(properties, subject.Property{Name: "hordwise:smb-version", Value: version.Name})
			for _, algorithm := range version.Primitives {
				if !signing[algorithm] {
					signing[algorithm] = true
					role := subject.MAC
					if algorithm == "MD5" {
						role = subject.Hash // SMB 1 hashes its key and the message together
					}
					assets = append(assets, subject.Algorithm{Name: algorithm, Role: role, Primitives: []string{algorithm}})
				}
			}
		}
		for _, cipher := range side.Ciphers {
			assets = append(assets, subject.Algorithm{Name: cipher.Name, Role: subject.Encryption, Primitives: cipher.Primitives})
		}
		b.AddProtocol(subject.ProtocolComponent{Ref: ref, Name: name, Kind: "other", Properties: properties, Assets: assets})
	}
}
