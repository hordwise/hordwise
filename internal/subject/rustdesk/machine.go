package rustdesk

// This file is what a machine has of RustDesk. Reading it is package collectors/rustdesk.

import (
	"strconv"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// What the findings call it.
const (
	aboutSession = "RustDesk"
	aboutKey     = "RustDesk key"
)

// Machine is a machine's RustDesk as a subject. It holds nothing.
type Machine struct{}

var (
	_ subject.Host      = Machine{}
	_ subject.Sectioned = Machine{}
	_ subject.Showing   = Machine{}
)

func (Machine) Name() string { return Name }

// Section puts it with the platforms, as its encryption is neither TLS nor SSH.
func (Machine) Section() subject.Section { return subject.SectionPlatforms }

// Shown says which findings the section shows with their verdicts.
func (Machine) Shown() subject.Shown {
	return subject.Shown{Starts: []string{aboutSession + ":", aboutKey + ": "}}
}

// ReadinessAnswer is empty, and Readiness gives no parts: the machine's answers are about TLS, SSH and
// VPNs, and what a quantum computer could break here is a finding.
func (Machine) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Machine) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

func (Machine) Present(report *machinereport.Report) bool { return report.RustDesk != nil }

// Judge classifies what protects a session through a server, and the keys. Direct IP access has no
// cryptography to judge: the section says that it is not encrypted.
func (Machine) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, algorithm := range report.RustDesk.Session {
		var verdict judgement.Verdict
		if algorithm.Name == rustdeskreport.KeyEstablishment {
			verdict = c.ClassifyAs(subject.ProtocolMachine, subject.UseKeyEstablishment, algorithm.Name, algorithm.Primitives)
		} else {
			verdict = c.Classify(subject.ProtocolMachine, algorithm.Name, algorithm.Primitives)
		}
		f.Judge(rustdeskreport.PartSession, algorithm.Name, verdict)
		f.NoteAbout(aboutSession, "uses "+algorithm.Name, verdict)
	}
	for _, key := range report.RustDesk.Keys {
		if key.Algorithm == "" {
			continue
		}
		verdict := c.ClassifyAs(subject.ProtocolMachine, subject.UseEndEntity, key.Algorithm, []string{key.Algorithm})
		f.Judge(rustdeskreport.PartKey, key.File, verdict)
		f.Note(aboutKey, key.Algorithm+" ("+key.File+")", verdict)
	}
}

// Draw shows the sessions, direct IP access and the keys.
func (Machine) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	found := report.RustDesk
	d.Heading("RUSTDESK")
	d.Explain("RustDesk shows and controls the screen of a computer over the network, with encryption of its own. " +
		"This section shows what protects its sessions, and lists the private keys that it has on this machine.")
	rows := [][]string{}
	if state := stateText(found.ProgramUse, report.Running); state != "" {
		rows = append(rows, []string{"Program:", state})
	}
	if state := stateText(found.ServerUse, report.Running); state != "" {
		rows = append(rows, []string{"RustDesk server:", state})
	}
	if len(rows) > 0 {
		d.Table(4, rows)
	}
	if len(found.Session) > 0 {
		drawSessions(found, v, d)
	}
	if len(found.Keys) > 0 {
		drawKeys(found.Keys, v, d)
	}
}

// stateText says whether a program was running; empty if that is not known, or it is not there.
func stateText(use string, running *machinereport.RunningPrograms) string {
	switch use {
	case machinereport.UseRunning:
		return "running"
	case machinereport.UseNotSeen:
		return running.Idle()
	}
	return ""
}

// drawSessions shows both ways to connect to this computer.
func drawSessions(found *rustdeskreport.Machine, v *judgement.Report, d subject.Drawing) {
	d.Subheading("Sessions through a RustDesk server")
	rows := [][]string{}
	for _, algorithm := range found.Session {
		purpose := "Encryption"
		if algorithm.Name == rustdeskreport.KeyEstablishment {
			purpose = "Key establishment"
		}
		rows = append(rows, []string{purpose, algorithm.Name, d.VerdictCell(v.Of(rustdeskreport.PartSession, algorithm.Name))})
	}
	d.NamedTable(4, []string{"PURPOSE", "ALGORITHM", d.VerdictColumn()}, rows)

	d.Subheading("Direct IP access")
	if len(found.Computers) == 0 {
		d.NoteAt(4, "RustDesk is running, and its settings were not found. Direct IP access, which is not encrypted, may be on.")
		return
	}
	rows, on := [][]string{}, false
	for _, settings := range found.Computers {
		access := "off"
		switch {
		case settings.NotRead != "":
			access = "not known: " + settings.NotRead
		case settings.DirectAccess:
			access, on = "on, port "+strconv.Itoa(settings.Port)+", not encrypted", true
		}
		rows = append(rows, []string{settings.File, access})
	}
	d.NamedTable(4, []string{"SETTINGS", "DIRECT IP ACCESS"}, rows)
	if on {
		d.NoteAt(4, "RustDesk does not encrypt direct IP access: anyone on the way can see the screen and what is typed.")
	}
}

func drawKeys(keys []rustdeskreport.Key, v *judgement.Report, d subject.Drawing) {
	d.Subheading("RustDesk's keys")
	rows := [][]string{}
	for _, key := range keys {
		proves := "Computer"
		if key.Owner == rustdeskreport.KindServer {
			proves = "RustDesk server"
		}
		verdict := d.NotAssessed(key.NotRead)
		if key.Algorithm != "" {
			verdict = d.VerdictCell(v.Of(rustdeskreport.PartKey, key.File))
		}
		rows = append(rows, []string{key.File, proves, key.Algorithm, verdict})
	}
	d.NamedTable(4, []string{"FILE", "PROVES", "KEY", d.VerdictColumn()}, rows)
}

// AddToCBOM adds a component for the program, which points at what protects its sessions, and each key as
// a private key.
func (Machine) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	found := report.RustDesk
	if len(found.Session) > 0 {
		made := subject.ProtocolComponent{Ref: "protocol:rustdesk", Name: "RustDesk", Kind: "other", Assets: []subject.Asset{}, Properties: []subject.Property{}}
		for _, algorithm := range found.Session {
			role := subject.Encryption
			if algorithm.Name == rustdeskreport.KeyEstablishment {
				role = subject.KeyEstablishment
			}
			made.Assets = append(made.Assets, subject.Algorithm{Name: algorithm.Name, Role: role, Primitives: algorithm.Primitives})
		}
		for _, settings := range found.Computers {
			made.Properties = append(made.Properties, subject.Property{Name: "hordwise:source", Value: settings.File})
			if settings.DirectAccess {
				made.Properties = append(made.Properties, subject.Property{Name: directAccessProperty, Value: "port " + strconv.Itoa(settings.Port) + ", not encrypted"})
			}
		}
		b.AddProtocol(made)
	}
	for _, key := range found.Keys {
		if key.Algorithm == "" {
			continue
		}
		b.AddPublicKey(subject.KeyComponent{Ref: subject.PrivateKeyRef(key.File, ""), Name: key.File, Algorithm: key.Algorithm, Private: true,
			Locations:  subject.LocationsOf(key.File),
			Properties: []subject.Property{{Name: "hordwise:note", Value: "RustDesk: the key of the " + key.Owner}}})
	}
}
