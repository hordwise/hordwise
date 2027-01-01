// Package wincrypto is the Windows cryptography subject (see package subject): Windows' own
// cryptography files and the public-key algorithms CNG offers. It holds
// facts only (no verdicts and no readiness answer): the files are shown with
// their versions, and the algorithms show whether this Windows has ML-KEM
// and ML-DSA.
//
// This package works only from the report: it draws the WINDOWS CRYPTOGRAPHY
// section and adds the CBOM components. Reading is in
// scan/host/collectors/wincrypto.
package wincrypto

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Name is the subject's name.
const Name = "windows_crypto"

// Subject is Windows' cryptography as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host = Subject{}
	_ subject.Able = Subject{}
)

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: it gives no readiness parts.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *machinereport.Report) bool { return report.WindowsCrypto != nil }

// Abilities says which post-quantum algorithms CNG has.
func (Subject) Abilities(report *machinereport.Report) []machinereport.Ability {
	if report.WindowsCrypto == nil {
		return nil
	}
	return []machinereport.Ability{{Part: windowsreport.PartWindowsCrypto, Item: "CNG", Name: "Windows cryptography (CNG)",
		Capabilities: Capabilities(report.WindowsCrypto.CNGAlgorithms)}}
}

// Readiness gives no parts.
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// Judge does nothing: the policy has no rule for these facts.
func (Subject) Judge(*machinereport.Report, subject.Classifier, subject.HostFindings) {}

// Draw lists Windows' cryptography files and the public-key algorithms CNG
// offers.
func (Subject) Draw(report *machinereport.Report, _ *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	w := report.WindowsCrypto
	d.Heading("WINDOWS CRYPTOGRAPHY")
	d.Explain("CNG (Cryptography API: Next Generation) is Windows' own cryptography, which SChannel and many other programs use. This section lists its files and the public-key algorithms it offers.")
	d.Subheading("System files")
	files := slices.Clone(w.SystemFiles)
	slices.SortFunc(files, func(a, b windowsreport.File) int { return strings.Compare(a.Name, b.Name) })
	rows := [][]string{}
	for _, f := range files {
		rows = append(rows, []string{f.Name, d.NoneIfEmpty(f.Version), f.Role})
	}
	d.NamedTable(4, []string{"FILE", "VERSION", "ROLE"}, rows)

	d.Subheading("Public-key algorithms that CNG offers")
	d.NoteAt(4, "Any program can use these algorithms. For TLS connections, SChannel uses only those that are also on its own lists, which are in the SChannel part of this report. "+
		"An algorithm can therefore be available in Windows without being available for TLS.")
	byLabel := map[string][]string{}
	for _, a := range w.CNGAlgorithms {
		label := kindLabels[a.Kind]
		if label == "" {
			label = "Other"
		}
		byLabel[label] = append(byLabel[label], a.Name)
	}
	rows = [][]string{}
	for _, label := range []string{"Key establishment", "Signatures", "Encryption", "Other"} {
		if names := byLabel[label]; len(names) > 0 {
			rows = append(rows, []string{label + ":", strings.Join(names, ", ")})
		}
	}
	if can := Capabilities(w.CNGAlgorithms); len(can) > 0 {
		rows = append(rows, []string{"Post-quantum:", strings.Join(can, ", ")})
	}
	d.Table(4, rows)
}

// kindLabels name CNG's kinds of algorithm in the report's words. Both ways of agreeing
// a key are one kind there.
var kindLabels = map[string]string{
	"key encapsulation": "Key establishment", "key agreement": "Key establishment",
	"signature": "Signatures", "encryption": "Encryption",
}

// AddToCBOM adds a library component for each of Windows' cryptography
// files. CNG's algorithm list goes on bcryptprimitives.dll, which holds
// them.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	w := report.WindowsCrypto
	for _, f := range w.SystemFiles {
		properties := []subject.Property{{Name: "hordwise:found-by", Value: "Windows system file"}, {Name: "hordwise:role", Value: f.Role}}
		if f.Name == "bcryptprimitives.dll" {
			names := []string{}
			for _, a := range w.CNGAlgorithms {
				names = append(names, a.Name+" ("+a.Kind+")")
			}
			properties = append(properties, subject.Property{Name: "hordwise:cng-algorithms", Value: strings.Join(names, ", ")})
			for _, capability := range Capabilities(w.CNGAlgorithms) {
				properties = append(properties, subject.Property{Name: "hordwise:capability", Value: capability})
			}
		}
		b.AddApplication(subject.ApplicationComponent{
			Ref: "library:" + f.Path + "@" + f.Version, Name: f.Name, Version: f.Version,
			Library: true, Description: f.Description, Publisher: "Microsoft Corporation", Properties: properties,
			Locations: subject.LocationsOf(f.Path),
		})
	}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionPlatforms }
