// Package kerberos is the subject (see package subject) of Kerberos's own settings: the
// encryption types that krb5.conf allows, and those of the keys that a server makes
// (kdc.conf). On Windows they are in the registry, and Windows' own default counts too, as every
// machine in a domain uses Kerberos. Many networks log in with it.
//
// Reading them is package collectors/kerberos. What a Red Hat crypto policy allows Kerberos
// is part of the policy (package cryptopolicy). None of the types uses a public key, so they
// have no part in the answers about post-quantum readiness.
package kerberos

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/kerberosreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Name is the subject's name.
const Name = "kerberos"

// partType names the verdicts on encryption types in the report's verdicts.
const partType = "kerberos_encryption_type"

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
	return subject.Shown{Starts: []string{"Kerberos setting ", windowsDefault + ":"}}
}

// ReadinessAnswer is empty, and Readiness gives no parts: there is no public key.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

func (Subject) Present(report *machinereport.Report) bool { return len(report.Kerberos) > 0 }

// Judge classifies each type by its cipher and checksum.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, setting := range report.Kerberos {
		for _, t := range setting.Types {
			verdict := subject.NotFallback.Classify(c, subject.ProtocolMachine, subject.UseKerberos, t.Name, t.Primitives)
			f.Judge(partType, t.Name, verdict)
			about := "Kerberos setting `" + setting.Name + "`" + place(setting)
			if setting.Default {
				about = windowsDefault
			}
			f.NoteAbout(about, "allows encryption type "+t.Name, verdict)
		}
	}
}

// windowsDefault starts a finding about what Windows allows where nothing is set.
const windowsDefault = "Windows' default for Kerberos"

// place says where a setting is, in a finding and in the CBOM.
func place(setting kerberosreport.Setting) string {
	text := " in " + setting.File
	if setting.Realm != "" {
		text = " of realm " + setting.Realm + text
	}
	if setting.Container != "" {
		text += " in " + setting.Container
	}
	return text
}

// in is the start of a component's name for a container's setting.
func in(container string) string {
	if container == "" {
		return ""
	}
	return container + ":"
}

// titles say what each setting is about.
var titles = map[string]string{
	kerberosreport.Permitted:      "Encryption types that Kerberos may use",
	kerberosreport.Login:          "Encryption types asked for at login",
	kerberosreport.Service:        "Encryption types asked for to use a service",
	kerberosreport.Keys:           "Keys that the Kerberos server makes for its accounts",
	kerberosreport.HeimdalAll:     "Encryption types that Kerberos asks for",
	kerberosreport.HeimdalLogin:   "Encryption types asked for at login",
	kerberosreport.HeimdalService: "Encryption types asked for to use a service",
	kerberosreport.WindowsAllowed: "Encryption types that Windows' Kerberos may use",
	kerberosreport.WindowsAssumed: "Encryption types assumed for accounts that name none",
	kerberosreport.MasterKey:      "Key that the Kerberos server's database is encrypted with",
}

// Draw shows each setting with its types, classified.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	d.Heading("KERBEROS")
	d.Explain("Many networks use Kerberos for logging in. This section lists the encryption types that its own settings name" + byDefault(report) + ". " +
		"None of them uses public-key cryptography, which is what a quantum computer could break.")
	for _, setting := range report.Kerberos {
		title := titles[setting.Name]
		if setting.Name == kerberosreport.Permitted && setting.Server {
			title = "Encryption types that the Kerberos server may use"
		}
		if title == "" {
			title = "Encryption types"
		}
		d.Subheading(title)
		about := [][]string{{"Setting:", "`" + setting.Name + "`"}}
		if setting.Default {
			about[0][1] += " is not set, and Windows' default applies"
		}
		if setting.Realm != "" {
			about = append(about, []string{"Realm:", setting.Realm})
		}
		if setting.File != "" {
			about = append(about, []string{fileLabel(setting), setting.File})
		}
		if setting.Container != "" {
			about = append(about, []string{"Container:", setting.Container})
		}
		d.Table(4, about)
		if len(setting.Types) == 0 {
			d.Gap()
			d.NoteAt(4, notKnown(setting))
			continue
		}
		rows := [][]string{}
		for _, t := range setting.Types {
			rows = append(rows, []string{t.Name, d.VerdictCell(v.Of(partType, t.Name))})
		}
		d.NamedTable(4, []string{"NAME", d.VerdictColumn()}, rows)
	}
}

// byDefault adds to the section's explanation that a default is listed.
func byDefault(report *machinereport.Report) string {
	if slices.ContainsFunc(report.Kerberos, func(s kerberosreport.Setting) bool { return s.Default }) {
		return ", and what Windows allows if they are not set. A type that is allowed is not always in use"
	}
	return ""
}

// fileLabel heads the place of a setting: Windows' settings are in its registry.
func fileLabel(setting kerberosreport.Setting) string {
	if strings.HasPrefix(setting.File, `HKLM\`) {
		return "Registry key:"
	}
	return "File:"
}

// notKnown says why a default has no types.
func notKnown(setting kerberosreport.Setting) string {
	if setting.Name == kerberosreport.WindowsAssumed {
		return "This default is not judged, as it depends on Windows' updates. Those of April 2026 changed it to AES only, where RC4 was allowed before."
	}
	return "Hordwise does not know which types this version of Windows allows by default."
}

// AddToCBOM adds a component for each setting, which points at its algorithms.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	for _, setting := range report.Kerberos {
		if len(setting.Types) == 0 {
			continue // a default that is not known
		}
		source := setting.File
		name := "Kerberos (" + setting.Name + place(setting) + ")"
		if setting.Default {
			source, name = "Windows' default", "Kerberos (Windows' default)"
		}
		assets := []subject.Asset{}
		for _, t := range setting.Types {
			assets = append(assets, subject.Algorithm{Name: t.Name, Role: subject.Encryption, Primitives: t.Primitives})
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:  "protocol:kerberos:" + in(setting.Container) + setting.File + ":" + setting.Realm + ":" + setting.Name,
			Name: name, Kind: "other", Version: "5", Assets: assets,
			Properties: []subject.Property{{Name: "hordwise:source", Value: source}},
		})
	}
}
