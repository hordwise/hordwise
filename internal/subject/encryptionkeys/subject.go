// Package encryptionkeys is the subject for the keys that people and services open encrypted files,
// messages and backups with: those of GnuPG, age, SOPS and hiera-eyaml, the certificates of Windows' users, the
// keys of Windows' domains, FreeBSD's crash dumps and Macs' disks, and those of backup programs (see package subject).
//
// This package works only from the report. Reading the keys is in
// scan/host/collectors/encryptionkeys. They have no part in the machine's "data at rest" answer
// (subject/disk), which is about its disks.
package encryptionkeys

import (
	"strconv"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/layout"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// Subject is the encryption keys as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Placed    = Subject{}
	_ subject.Showing   = Subject{}
	_ subject.Sectioned = Subject{}
)

// category starts the findings about these keys.
const category = "Encryption key"

func (Subject) Name() string { return "encryption_keys" }

// Section puts the keys with the certificates and keys, and Place after the private key files.
func (Subject) Section() subject.Section { return subject.SectionCertificates }
func (Subject) Place() subject.Place     { return subject.PlaceAfterConfigs }

// Shown says which findings the section shows with their verdicts.
func (Subject) Shown() subject.Shown { return subject.Shown{Starts: []string{category + ": "}} }

func (Subject) Present(report *machinereport.Report) bool { return len(report.EncryptionKeys) > 0 }

// ReadinessAnswer is empty, and Readiness gives no parts (see the package comment).
func (Subject) ReadinessAnswer() subject.MachineAnswer                 { return subject.MachineAnswer{} }
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// keyText is a key in a few words: "RSA 3072 bits", "ML-KEM-768+X25519".
func keyText(k encryptionkeyreport.Key) string {
	return certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
}

// Judge classifies each key as key establishment: what it protects can be copied today and read
// later. A key that may only sign is judged in the same way, as Hordwise cannot rule out that it
// protects data.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, k := range report.EncryptionKeys {
		if k.Algorithm == "" {
			continue
		}
		verdict := c.ClassifyAs(subject.ProtocolMachine, subject.UseKeyEstablishment, keyText(k), certinfo.KeyPrimitives(k.Algorithm, int(k.Bits), k.Curve))
		f.Judge(encryptionkeyreport.PartKey, k.Item(), verdict)
		f.Note(category, keyText(k)+" ("+k.Item()+")", verdict)
	}
}

// Draw lists the keys.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	d.Heading("ENCRYPTION KEYS")
	d.Explain("This section lists the keys that can open encrypted files, messages, backups, crash dumps and saved secrets, or recover encrypted disks: those of GnuPG, age, SOPS, hiera-eyaml, Windows, FreeBSD, macOS and backup programs. " +
		"Hordwise never shows or saves the secret part, and leaves out the names and email addresses that the keys contain.")
	rows, notKnown, master, domain, organisation := [][]string{{"KEY", "PROGRAM", "BELONGS TO", "USED FOR", "FILE", "LINE", d.VerdictColumn()}}, false, false, false, false
	for _, k := range report.EncryptionKeys {
		line := ""
		if k.Line > 0 {
			line = strconv.Itoa(k.Line)
		}
		key, verdict := keyText(k), ""
		if k.Algorithm == "" {
			key, verdict = "not known", d.NotAssessed(k.NotRead)
		} else {
			verdict = d.VerdictCell(v.Of(encryptionkeyreport.PartKey, k.Item()))
		}
		notKnown = notKnown || k.Use == encryptionkeyreport.UseNotKnown
		master = master || k.Use == encryptionkeyreport.UseBackupMaster
		domain = domain || k.Use == encryptionkeyreport.UseSavedSecrets
		organisation = organisation || k.Use == encryptionkeyreport.UseDiskRecoveryOrganisation
		rows = append(rows, []string{key, k.Program, k.Owner, wording.UpperFirst(k.Use), k.File, line, verdict})
	}
	d.HeadedTable(2, layout.WithoutEmptyColumns(rows)) // GnuPG's and Windows' keys have no line
	if notKnown {
		d.Note("\u201cNot known\u201d means that Hordwise could not tell whether the key encrypts or only signs. It is judged as if it encrypts.")
	}
	if master {
		d.Note("A master key can open the backups as well as the machine's own key. Its private half may be kept elsewhere.")
	}
	if domain {
		d.Note("A domain key can open the passwords and private keys that Windows has saved for any user of the domain. Its private half is on the domain controllers.")
	}
	if organisation {
		d.Note("An organisation key can open the disk of every Mac that was set up with it. Hordwise cannot tell whether this Mac's disk was.")
	}
}

// AddToCBOM adds each key, described from its public part: as a private key, unless the file has
// only the public half.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	for _, k := range report.EncryptionKeys {
		if k.Algorithm == "" {
			continue
		}
		text := k.Program + " key: used for encryption"
		if k.Use == encryptionkeyreport.UseNotKnown {
			text = k.Program + " key: not known whether it encrypts or only signs"
		}
		ref := subject.PrivateKeyRef(k.Item(), "")
		if k.PublicOnly {
			ref = "encryption-key:" + k.Item()
		}
		switch k.Use {
		case encryptionkeyreport.UseBackups:
			text = k.Program + " key: used to encrypt backups"
		case encryptionkeyreport.UseBackupMaster:
			text = k.Program + " master key: used to encrypt backups"
		case encryptionkeyreport.UseCrashDumps:
			text = k.Program + " key: used to encrypt crash dumps"
		case encryptionkeyreport.UseDiskRecovery:
			text = k.Program + " key: used to encrypt the recovery key of the disk"
		case encryptionkeyreport.UseDiskRecoveryOrganisation:
			text = k.Program + " organisation key: used to recover the disks of Macs"
		case encryptionkeyreport.UseSavedSecrets:
			text = k.Program + " domain key: used to encrypt the secrets that Windows saves for users"
		}
		b.AddPublicKey(subject.KeyComponent{
			Ref: ref, Name: k.Item(), ID: k.Keygrip,
			Algorithm: k.Algorithm, Bits: int(k.Bits), Curve: k.Curve, Private: !k.PublicOnly,
			Locations:  subject.LocationsOf(k.File),
			Properties: []subject.Property{{Name: "hordwise:note", Value: text}},
		})
	}
}
