// Package tang is the Tang server subject (see package subject): the keys of the machine's Tang
// server, which lets other machines unlock their encrypted disks over the network.
//
// This package works only from the report. Reading the keys is in
// scan/host/collectors/tang. They have no part in the machine's own "data at rest" answer
// (subject/disk), as it is the disks of other machines that they unlock.
package tang

import (
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/tangreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Subject is the Tang server as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Placed    = Subject{}
	_ subject.Showing   = Subject{}
	_ subject.Sectioned = Subject{}
)

// category starts the findings about these keys.
const category = "Tang server key"

func (Subject) Name() string { return "tang_server" }

// Section puts the keys with the disks, and Place straight after them.
func (Subject) Section() subject.Section { return subject.SectionDiskBoot }
func (Subject) Place() subject.Place     { return subject.PlaceEarly }

// Shown says which findings the section shows with their verdicts.
func (Subject) Shown() subject.Shown { return subject.Shown{Starts: []string{category + ": "}} }

func (Subject) Present(report *machinereport.Report) bool { return report.TangServer != nil }

// ReadinessAnswer is empty, and Readiness gives no parts (see the package comment).
func (Subject) ReadinessAnswer() subject.MachineAnswer                 { return subject.MachineAnswer{} }
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// keyText is a key in a few words: "ECDH P-521".
func keyText(k tangreport.Key) string {
	return certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
}

// Judge classifies an exchange key as key establishment: what it protects can be copied today
// and read later. A signing key is judged as a server's own key. Replaced keys are judged in
// the same way, as they still unlock disks.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, k := range report.TangServer.Keys {
		if k.Algorithm == "" {
			continue
		}
		use := subject.UseKeyEstablishment
		if k.Purpose == tangreport.PurposeSigning {
			use = subject.UseEndEntity
		}
		verdict := c.ClassifyAs(subject.ProtocolMachine, use, keyText(k), certinfo.KeyPrimitives(k.Algorithm, int(k.Bits), k.Curve))
		f.Judge(tangreport.PartKey, k.File, verdict)
		f.Note(category, keyText(k)+" ("+k.File+")", verdict)
	}
}

// Draw lists the server's keys.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	server := report.TangServer
	d.Heading("TANG SERVER KEYS")
	d.Explain("This section lists the keys of the Tang server on this machine, which lets other machines unlock their " +
		"encrypted disks over the network. A future quantum computer could work out the key of a disk from a copy of " +
		"that disk, if the disk can be unlocked with a classical exchange key.")
	rows := [][]string{}
	if state := serverState(server, report.Running); state != "" {
		rows = append(rows, []string{"Server:", state})
	}
	rows = append(rows, []string{"Folder:", server.Folder})
	if server.NotRead != "" {
		d.Table(2, append(rows, []string{"Keys:", "not read, as " + server.NotRead}))
		return
	}
	d.Table(2, rows)
	if len(server.Keys) == 0 {
		d.Note("It has no keys yet. Tang makes them when it is first used.")
		return
	}

	table, atRisk := [][]string{{"KEY", "USED FOR", "STATE", d.VerdictColumn()}}, false
	for _, k := range server.Keys {
		state := "current"
		if k.Replaced {
			state = "replaced, still accepted"
		}
		if k.Algorithm == "" {
			table = append(table, []string{"not known", "", state, d.NotAssessed(k.NotRead)})
			continue
		}
		verdict := v.Of(tangreport.PartKey, k.File)
		atRisk = atRisk || k.Purpose == tangreport.PurposeExchange && verdict.Classification == judgement.NonCompliant
		table = append(table, []string{keyText(k), purposeText(k.Purpose), state, d.VerdictCell(verdict)})
	}
	d.HeadedTable(2, table)
	if atRisk {
		d.Note("The machines that use this server should be assessed.")
	}
}

// purposeText says what a key is for.
func purposeText(purpose string) string {
	if purpose == tangreport.PurposeSigning {
		return "Signing the keys"
	}
	return "Unlocking disks"
}

// serverState says whether the server was running; empty if that is not known.
func serverState(server *tangreport.Server, running *machinereport.RunningPrograms) string {
	switch server.Use {
	case machinereport.UseListening:
		ports := []string{}
		for _, port := range server.Ports {
			ports = append(ports, strconv.Itoa(port))
		}
		if len(ports) == 1 {
			return "listening on port " + ports[0]
		}
		return "listening on ports " + strings.Join(ports, ", ")
	case machinereport.UseRunning:
		return "running"
	case machinereport.UseNotSeen:
		return running.Idle()
	case machinereport.UseSetToStart, machinereport.UseSwitchedOff:
		return running.IdleServer(server.Use)
	}
	return ""
}

// AddToCBOM adds each key as a private key, described from its public part.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	for _, k := range report.TangServer.Keys {
		if k.Algorithm == "" {
			continue
		}
		text := "Tang server: " + strings.ToLower(purposeText(k.Purpose))
		if k.Replaced {
			text += " (replaced, still accepted)"
		}
		b.AddPublicKey(subject.KeyComponent{
			Ref: subject.PrivateKeyRef(k.File, ""), Name: k.File, ID: k.Thumbprint,
			Algorithm: k.Algorithm, Bits: int(k.Bits), Curve: k.Curve, Private: true,
			Locations:  subject.LocationsOf(k.File),
			Properties: []subject.Property{{Name: "hordwise:note", Value: text}},
		})
	}
}
