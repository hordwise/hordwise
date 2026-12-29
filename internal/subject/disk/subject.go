// Package disk is the disk encryption subject (see package subject): the
// encrypted volumes of the machine (LUKS on Linux, BitLocker on Windows, GELI on FreeBSD, ZFS),
// their data cipher, and whether any can be unlocked with public-key
// cryptography, which a quantum computer could break.
//
// This package works only from the report, so a saved one is judged in the same
// way: the verdicts, the DISK ENCRYPTION section of the report and its CBOM
// components (this file), and the readiness answer, "data at rest" (parts.go).
// Reading the volumes is in scan/host/collectors/disk.
package disk

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/diskreport"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/scalar"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/subject/layout"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// Name is the subject's name.
const Name = "disk"

// readinessProtocol is what the machine's summary calls these parts, and
// the name its "data at rest" answer is set under.
const readinessProtocol = machinereport.AnswerDisk

// Subject is the disk encryption as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Placed  = Subject{}
	_ subject.Pathed  = Subject{}
	_ subject.Showing = Subject{}
)

// Early puts the section before the package list, where the report has
// always had it (see subject.Placed).
func (Subject) Place() subject.Place { return subject.PlaceEarly }

func (Subject) Name() string { return Name }

// Paths are the files and folders the findings are at (see
// subject.Pathed).
func (Subject) Paths(report *machinereport.Report) []string {
	paths := []string{}
	if report.DiskEncryption != nil {
		for _, v := range report.DiskEncryption.Volumes {
			paths = append(paths, v.Device)
		}
	}
	return paths
}

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{Starts: []string{"Disk encryption: ", "Disk unlock: "}}
}

// ReadinessAnswer describes the answer the parts below make up.
func (Subject) ReadinessAnswer() subject.MachineAnswer {
	return subject.MachineAnswer{Protocol: readinessProtocol, Label: "Data at rest"}
}

func (Subject) Present(report *machinereport.Report) bool { return report.DiskEncryption != nil }

// Readiness gives a part for each volume, and one for what could not be
// looked at.
func (Subject) Readiness(report *machinereport.Report) []machinereport.PQPart {
	return diskParts(report.DiskEncryption)
}

// Judge classifies each volume's data cipher, and the public-key algorithm
// of each way to unlock it.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.DiskEncryption.Volumes {
		v := &report.DiskEncryption.Volumes[i]
		if len(v.Primitives) > 0 {
			verdict := c.Classify(subject.ProtocolMachine, v.Algorithm, v.Primitives)
			f.Judge(diskreport.PartDiskVolume, v.Device, verdict)
			f.Note("Disk encryption", v.Algorithm+" ("+v.Device+")", verdict)
		}
		for k := range v.Unlock {
			method := &v.Unlock[k]
			if len(method.Primitives) == 0 {
				continue
			}
			verdict := c.ClassifyAs(subject.ProtocolMachine, subject.UseKeyEstablishment, method.Type, method.Primitives)
			f.Judge(diskreport.PartDiskUnlock, diskreport.UnlockItem(v.Device, method.Type), verdict)
			f.Note("Disk unlock", method.Type+" ("+v.Device+")", verdict)
		}
	}
}

// Draw lists the encrypted volumes and what unlocks each.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, r *machinereport.PQReadiness, d subject.Drawing) {
	disks := report.DiskEncryption
	d.Heading("DISK ENCRYPTION")
	d.Explain("This section lists the encrypted disks and how each is unlocked. If a disk can be unlocked using classical " +
		"public-key cryptography, a future quantum computer could open a copy of it that is made today.")
	rows := [][]string{}
	// With no disks to answer for, the answer would only repeat "none found".
	something := len(disks.Volumes) > 0 || disks.DisksNotReadable > 0 || disks.NotChecked != ""
	if something && r != nil && r.Answer(readinessProtocol) != "" {
		rows = append(rows, []string{"Post-quantum (disk unlock):", d.AnswerText(r.Answer(readinessProtocol))})
	}
	if disks.NotChecked != "" {
		d.Table(2, append(rows, []string{"Not checked:", disks.NotChecked}))
		return
	}
	found := strconv.Itoa(len(disks.Volumes))
	if len(disks.Volumes) == 0 {
		found = "none found"
	}
	rows = append(rows, []string{"Encrypted disks:", found})
	// Only Linux and FreeBSD count these: Windows answers for all disks, or for none.
	if disks.DisksNotReadable > 0 {
		them := "them"
		if disks.DisksNotReadable == 1 {
			them = "it"
		}
		rows = append(rows, []string{"Disks not read:", fmt.Sprintf("%d. To include %s, run Dernspur as root.", disks.DisksNotReadable, them)})
	}
	d.Table(2, rows)
	for _, volume := range disks.Volumes {
		drawVolume(volume, v, d)
	}
}

// drawVolume draws one encrypted volume: its cipher, and what unlocks it.
func drawVolume(volume diskreport.Volume, v *judgement.Report, d subject.Drawing) {
	name := volume.Device + " (" + volume.Format
	switch volume.MappedAs {
	case "":
	case volume.Device:
		name += ", open"
	default:
		name += ", open as " + volume.MappedAs
	}
	d.Subheading(name + ")")
	rows := [][]string{}
	if volume.Unprotected {
		rows = append(rows, []string{"Protection:", "off, which leaves the key on the disk for anyone to read"})
	}
	if volume.Unread != "" {
		d.Table(4, append(rows, []string{"Not read:", volume.Unread}))
		return
	}
	rows = append(rows, []string{"Cipher:", volume.Algorithm + d.VerdictSuffix(v.Of(diskreport.PartDiskVolume, volume.Device))})
	if volume.Cipher != "" && volume.Cipher != volume.Algorithm {
		rows = append(rows, []string{"Setting:", wording.Code(volume.Cipher)})
	}
	if volume.KeyBits > 0 {
		rows = append(rows, []string{"Key:", keyText(volume.Algorithm, int(volume.KeyBits))})
	}
	if volume.HeaderFile != "" {
		rows = append(rows, []string{"Header:", volume.HeaderFile})
	}
	if len(volume.SameKey) > 0 {
		rows = append(rows, []string{"Same key:", firstFew(volume.SameKey)})
	}
	d.Table(4, rows)
	d.Label(4, "Unlocked by:")
	unlock := [][]string{{"METHOD", "USES PUBLIC KEYS", "DETAIL", d.VerdictColumn()}}
	for _, m := range volume.Unlock {
		uses, verdict := unlockCells(m, v.Of(diskreport.PartDiskUnlock, diskreport.UnlockItem(volume.Device, m.Type)), d)
		unlock = append(unlock, []string{m.Type, uses, m.Detail, verdict})
	}
	d.HeadedTable(6, layout.WithoutEmptyColumns(unlock))
}

// keyText is the size of a volume's key. XTS uses two keys, and its key is given as the
// size of both, which would seem to contradict the name of the cipher ("AES-256-XTS").
func keyText(algorithm string, bits int) string {
	text := fmt.Sprintf("%d bits", bits)
	if strings.Contains(algorithm, "XTS") && strings.Contains(algorithm, fmt.Sprintf("-%d-", bits/2)) {
		text += fmt.Sprintf(", as XTS uses two keys of %d bits", bits/2)
	}
	return text
}

// unlockCells says whether an unlock method uses public keys, and gives its verdict. Only a
// public-key method whose algorithm is known is judged.
func unlockCells(m diskreport.UnlockMethod, judged judgement.Verdict, d subject.Drawing) (uses, verdict string) {
	uses = m.PublicKey.YesNo()
	if m.PublicKey == scalar.Unknown {
		uses = "not known"
	}
	switch {
	case judged.Classification != "":
		return uses, d.VerdictCell(judged)
	case m.PublicKey == scalar.Yes:
		return uses, d.NotAssessed("its algorithm is not known")
	case m.PublicKey == scalar.No:
		return uses, d.NotAssessed("it uses no public-key cryptography")
	}
	return uses, d.NotAssessed("it may use public-key cryptography")
}

// firstFew names the first datasets of a list, which can have hundreds.
func firstFew(names []string) string {
	const most = 5
	if len(names) <= most+1 {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:most], ", ") + fmt.Sprintf(" and %d more", len(names)-most)
}

// AddToCBOM adds each encrypted volume as a protocol of type "other",
// pointing at its data cipher; how it is unlocked is kept in properties.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	for _, v := range report.DiskEncryption.Volumes {
		properties := []subject.Property{}
		for _, m := range v.Unlock {
			text := m.Type + ": public-key " + m.PublicKey.YesNo()
			if m.Detail != "" {
				text += " (" + m.Detail + ")"
			}
			properties = append(properties, subject.Property{Name: "dernspur:disk-unlock", Value: text})
		}
		if len(v.SameKey) > 0 {
			properties = append(properties, subject.Property{Name: "dernspur:note", Value: "the same key encrypts: " + strings.Join(v.SameKey, ", ")})
		}
		if v.HeaderFile != "" {
			properties = append(properties, subject.Property{Name: "dernspur:note", Value: "its header is in " + v.HeaderFile})
		}
		if v.Unprotected {
			properties = append(properties, subject.Property{Name: "dernspur:note", Value: "protection is off, which leaves the key on the disk for anyone to read"})
		}
		if v.Unread != "" {
			properties = append(properties, subject.Property{Name: "dernspur:note", Value: v.Unread})
		}
		component := subject.ProtocolComponent{
			Ref:        "protocol:disk:" + v.Device,
			Name:       v.Format + " encrypted volume " + v.Device,
			Kind:       "other",
			Properties: properties,
		}
		if v.Algorithm != "" {
			component.Assets = []subject.Asset{subject.Algorithm{Name: v.Algorithm, Role: subject.Encryption, Primitives: v.Primitives}}
		}
		b.AddProtocol(component)
	}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionDiskBoot }
