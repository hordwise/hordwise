// Package java judges, draws and exports the Java installations and the cryptography
// libraries inside Java archives.
//
// This package works only from the report, so a saved one is judged in the same way.
// Finding and reading them is in scan/host/collectors/java.
package java

// The Java installations as a finder (see package subject, Finder): Java has
// its own TLS code and its own list of trusted CAs, so each installation is
// an item of its own. This file is what the policy and the reports ask of it. What an
// installation does is worked out in abilities.go, and what its settings still allow in
// checks.go.

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/dernspur/dernspur/internal/data/catalogue"
	"github.com/dernspur/dernspur/internal/data/report/javareport"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/scalar"
	"github.com/dernspur/dernspur/internal/data/report/settingreport"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// InstallationsName is the finder's name.
const InstallationsName = "java"

// InstallationFinder is the Java installations as a finder. It holds nothing.
type InstallationFinder struct{}

var (
	_ subject.Finder    = InstallationFinder{}
	_ subject.Stacked   = InstallationFinder{}
	_ subject.Tabled    = InstallationFinder{}
	_ subject.Providing = InstallationFinder{}
	_ subject.Drawn     = InstallationFinder{}
	_ subject.Placed    = InstallationFinder{}
)

var _ subject.Referring = InstallationFinder{}

// MachineRefs says a machine depends on these components (subject.Referring).
func (InstallationFinder) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "java:", PerMachine: true}}
}

func (InstallationFinder) Name() string { return InstallationsName }

// Present says whether any installation was found.
func (InstallationFinder) Present(report *machinereport.Report) bool { return len(report.Java) > 0 }

// Rows is what the Java installations add to the software tables.
func (f InstallationFinder) Rows(report *machinereport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Compliance:     f.compliance(report, v, d),
		Findings:       f.findingsShown(report),
		NotFromPackage: f.notFromPackage(report),
		Extra:          f.extraRows(report),
	}
}

// notFromPackage gives the paths of the installations no package owns.
func (InstallationFinder) notFromPackage(report *machinereport.Report) []string {
	paths := []string{}
	for _, j := range report.Java {
		if j.NotFromPackage {
			paths = append(paths, j.Path)
		}
	}
	return paths
}

// Judge classifies each installation: the version, and every weakness its
// settings do not fully refuse.
func (InstallationFinder) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.Java {
		j := &report.Java[i]
		where := javareport.InstallationItem(*j)
		if len(j.Primitives) > 0 {
			verdict := c.Classify(subject.ProtocolMachine, "Java", j.Primitives)
			f.Judge(javareport.PartJava, j.Path, verdict)
			f.NoteItem(where, verdict)
		}
		for k := range j.Checks {
			check := &j.Checks[k]
			if check.Status == "disabled" {
				continue
			}
			verdict := c.Classify(subject.ProtocolMachine, check.Name, check.Primitives)
			f.Judge(javareport.PartJavaCheck, settingreport.CheckItem(j.Path, check.Name), verdict)
			what := "allows " + check.Name
			if check.Detail != "" {
				what += " (" + check.Detail + ")"
			}
			f.NoteAbout(where, what, verdict)
		}
	}
}

// Stacks gives a part for each installation: whether its TLS offers the
// post-quantum key exchange.
func (InstallationFinder) Stacks(report *machinereport.Report) []subject.StackPart {
	parts := []subject.StackPart{}
	for _, j := range report.Java {
		part := machinereport.SoftwarePart(machinereport.AnswerTLS, javareport.NameJava, j.Version)
		part.Path = j.Path
		switch {
		case slices.Contains(j.Capabilities, catalogue.JavaTLSMLKEM):
			part.Ready("TLS offers X25519MLKEM768")
		case slices.Contains(j.Capabilities, catalogue.JavaTLSMLKEMBackport):
			part.NotKnown("X25519MLKEM768 was added to this Java, but Dernspur could not tell whether it is on by default")
		case j.CapabilitiesNote != "":
			if j.MLKEMSwitchedOff { // in the files, or as a program is run
				part.NotReadyBySettings(j.CapabilitiesNote)
			} else {
				part.NotReady(j.CapabilitiesNote)
			}
		case j.Version == "":
			part.NotKnown("neither this Java's version nor its TLS code could be read")
		default:
			part.NotReady("Java has X25519MLKEM768 from version 27. Dernspur judged this one by its version, as it could not search its files")
		}
		parts = append(parts, subject.StackPart{PQPart: part, File: j.Path, Folder: true})
	}
	return subject.OfKind(machinereport.KindRuntime, parts)
}

// compliance gives each installation's COMPLIANCE cell, the same in TLS AND SSH
// SOFTWARE and in JAVA: its verdict, and the weaknesses its settings still
// allow that the policy refuses.
func (InstallationFinder) compliance(report *machinereport.Report, v *judgement.Report, d subject.Drawing) map[string]string {
	cells := map[string]string{}
	for _, j := range report.Java {
		cells[j.Path] = policyCell(j, v, d)
	}
	return cells
}

// policyCell is an installation's COMPLIANCE cell.
func policyCell(j javareport.Installation, v *judgement.Report, d subject.Drawing) string {
	verdict := v.Of(javareport.PartJava, j.Path)
	if verdict.Classification == "" {
		return d.NotAssessed("")
	}
	return d.PolicyColumn(verdict, alsoAllowed(j, v))
}

// alsoAllowed names the weaknesses that an installation's settings still allow and the
// policy refuses.
func alsoAllowed(j javareport.Installation, v *judgement.Report) []string {
	also := []string{}
	for _, check := range j.Checks {
		if check.Status != "disabled" && v.Of(javareport.PartJavaCheck, settingreport.CheckItem(j.Path, check.Name)).Classification == judgement.NonCompliant {
			also = append(also, check.Name)
		}
	}
	return also
}

// findingsShown are the installations' findings, which the table shows in its
// rows (when the report has readiness answers, which the rows come from).
func (InstallationFinder) findingsShown(report *machinereport.Report) []string {
	items := []string{}
	if report.PQReadiness != nil {
		for _, j := range report.Java {
			items = append(items, javareport.InstallationItem(j))
		}
	}
	return items
}

// Provides says which installations can negotiate the post-quantum TLS key
// exchange.
func (InstallationFinder) Provides(report *machinereport.Report, b subject.CBOM) {
	for _, j := range report.Java {
		if slices.Contains(j.Capabilities, catalogue.JavaTLSMLKEM) {
			b.ProvidesPostQuantumTLS(componentRef(j))
		}
	}
}

// componentRef is an installation's reference in the CBOM.
func componentRef(j javareport.Installation) string {
	refVersion := j.Version
	if j.Package != nil {
		refVersion = j.Package.Version
	}
	if refVersion == "" {
		refVersion = "unknown"
	}
	return "java:" + j.Path + "@" + refVersion
}

// AddToCBOM adds a component for each installation.
func (InstallationFinder) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	for _, j := range report.Java {
		properties := []subject.Property{
			{Name: "dernspur:path", Value: j.Path},
			{Name: "dernspur:found-by", Value: j.FoundBy},
			{Name: "dernspur:image-type", Value: j.ImageType},
			{Name: "dernspur:follows-crypto-policy", Value: policyWord(j.FollowsCryptoPolicy)},
		}
		purl := ""
		if j.Package != nil {
			purl = j.Package.PURL
			properties = append(properties, subject.Property{Name: "dernspur:package", Value: j.Package.Name + " " + j.Package.Version})
		}
		if j.CryptoPolicyHow != "" {
			properties = append(properties, subject.Property{Name: "dernspur:crypto-policy-how", Value: j.CryptoPolicyHow})
		}
		if j.TrustStore != "" { // its list of trusted CAs, as named in the host's dernspur:trust-store properties
			properties = append(properties, subject.Property{Name: "dernspur:trust-store", Value: j.TrustStore})
		}
		for _, capability := range j.Capabilities {
			properties = append(properties, subject.Property{Name: "dernspur:capability", Value: capability})
		}
		if j.CapabilitiesNote != "" {
			properties = append(properties, subject.Property{Name: "dernspur:capabilities-note", Value: j.CapabilitiesNote})
		}
		if len(j.Primitives) > 0 {
			properties = append(properties, subject.Property{Name: "dernspur:primitives", Value: strings.Join(j.Primitives, ", ")})
		}
		for _, file := range j.SettingsFiles {
			properties = append(properties, subject.Property{Name: "dernspur:settings-file", Value: file})
		}
		for i, provider := range j.Providers {
			properties = append(properties, subject.Property{Name: "dernspur:security-provider", Value: strconv.Itoa(i+1) + ". " + provider})
		}
		properties = append(properties,
			subject.Property{Name: "dernspur:tls-disabled-algorithms", Value: strings.Join(j.TLSDisabledAlgorithms, ", ")},
			subject.Property{Name: "dernspur:certpath-disabled-algorithms", Value: strings.Join(j.CertPathDisabledAlgorithms, ", ")})
		for _, check := range j.Checks {
			text := check.Name + ": " + check.Status
			if check.Detail != "" {
				text += " (" + check.Detail + ")"
			}
			properties = append(properties, subject.Property{Name: "dernspur:check", Value: text})
		}
		for _, setting := range j.RunningSettings {
			properties = append(properties, subject.Property{Name: "dernspur:running-setting", Value: setting})
		}
		b.AddApplication(subject.ApplicationComponent{
			Ref: componentRef(j), Name: strings.TrimSpace("Java " + j.ImageType), Version: j.Version,
			PURL: purl, Description: j.Vendor, Framework: true, Properties: properties,
		})
	}
}

// Place says the section comes after the operating system's own settings
// (see subject.Placed).
func (InstallationFinder) Place() subject.Place { return subject.PlaceLate }

// Draw gives each installation a heading and a list of facts: whether it can
// use post-quantum key establishment and why, the policy's verdict, the
// weaknesses its settings still allow that the policy refuses, its trust store
// and its security providers. There are few installations and many facts, some
// of them long, which do not fit in the columns of one table. Java gets
// a section of its own because it has its own TLS code and its own trust
// store, whatever the system's libraries do.
//
// The table of known weaknesses (SSL 3.0, RSA key exchange and so on, and
// whether each installation's settings refuse it) is in the JSON report
// only: it is not about post-quantum readiness, and only Java had one (the
// user's choice, 2026-12-11). The weaknesses the policy refuses are named
// on a line of their own.
func (InstallationFinder) Draw(report *machinereport.Report, v *judgement.Report, readiness *machinereport.PQReadiness, d subject.Drawing) {
	d.Heading("JAVA")
	d.Explain("Java has its own TLS code and its own list of trusted root certificate authorities, which is why Dernspur assesses each installation separately. " +
		"A Java program uses the cryptography of the installation it runs on.")
	if len(report.Java) == 0 {
		d.Note("None were found.")
		return
	}

	// Each installation's post-quantum answer, as in TLS AND SSH SOFTWARE.
	answers := map[string]machinereport.PQPart{}
	if readiness != nil {
		for _, part := range readiness.Parts {
			if part.Protocol == machinereport.AnswerTLS {
				answers[part.Path] = part
			}
		}
	}

	// Best first, as every table: by the post-quantum answer, then the
	// policy's verdict, then the newest version (the user's choice,
	// 2026-12-11: they were in the order found). A copy is sorted, not the
	// report.
	installations := slices.Clone(report.Java)
	rank := func(j javareport.Installation) int {
		if order, known := answerOrder[answers[j.Path].PostQuantum]; known {
			return order
		}
		return answerOrder[machinereport.ReadyUnknown]
	}
	sort.SliceStable(installations, func(a, b int) bool {
		ja, jb := installations[a], installations[b]
		if rank(ja) != rank(jb) {
			return rank(ja) < rank(jb)
		}
		if pa, pb := classOrder(v.Of(javareport.PartJava, ja.Path).Classification), classOrder(v.Of(javareport.PartJava, jb.Path).Classification); pa != pb {
			return pa < pb
		}
		return newerVersion(ja.Version, jb.Version)
	})
	for _, j := range installations {
		d.Subheading(title(j))
		d.Table(4, facts(j, answers[j.Path], v, d))
	}
}

// title names an installation: "Java 21.0.13.1 (Red Hat, Inc., JDK)".
func title(j javareport.Installation) string {
	name := strings.TrimSpace("Java " + j.Version)
	if about := strings.Join(nonEmpty(j.Vendor, j.ImageType), ", "); about != "" {
		name += " (" + about + ")"
	}
	return name
}

// facts are the lines under an installation's heading. answer is its post-quantum
// answer, which is empty if there is none.
func facts(j javareport.Installation, answer machinereport.PQPart, v *judgement.Report, d subject.Drawing) [][]string {
	if answer.PostQuantum == "" {
		answer.PostQuantum = machinereport.ReadyUnknown
	}
	rows := [][]string{{"Post-quantum key establishment:", d.AnswerText(answer.PostQuantum)}}
	if answer.Why != "" {
		rows = append(rows, []string{"Reason:", answer.Why})
	}

	compliance := d.NotAssessed("")
	if verdict := v.Of(javareport.PartJava, j.Path); verdict.Classification != "" {
		compliance = d.PolicyColumn(verdict, nil)
	}
	rows = append(rows, []string{"Policy compliance:", compliance})
	if also := alsoAllowed(j, v); len(also) > 0 {
		rows = append(rows, []string{"Also allowed (non-compliant):", strings.Join(also, ", ")})
	}

	installed := ""
	if j.Package != nil {
		installed = j.Package.Name + " " + j.Package.Version
	}
	rows = append(rows, []string{"Path:", j.Path}, []string{"Package:", d.NoneIfEmpty(installed)})

	// This is the machine's own crypto policy (update-crypto-policies, on the Red
	// Hat family), not Dernspur's. Most machines have none to follow.
	if j.FollowsCryptoPolicy != scalar.Unknown {
		follows := policyWord(j.FollowsCryptoPolicy)
		if j.CryptoPolicyHow != "" {
			follows += ", through " + j.CryptoPolicyHow
		}
		rows = append(rows, []string{"Follows system crypto policy:", follows})
	}

	providers := d.NoneIfEmpty("")
	if len(j.Providers) > 0 {
		providers = d.LongList(wording.Count(len(j.Providers), "provider"), j.Providers)
	}
	rows = append(rows, []string{"Trust store:", d.NoneIfEmpty(j.TrustStore)}, []string{"Security providers:", providers})
	if j.ProvidersNote != "" {
		rows = append(rows, []string{"Provider list:", j.ProvidersNote})
	}
	return rows
}

// answerOrder sorts the rows best first, as every report lists the best
// first (the user's choice, 2026-12-11).
var answerOrder = map[string]int{machinereport.ReadyYes: 0, machinereport.ReadyPartly: 1, machinereport.ReadyUnknown: 2, machinereport.ReadyNo: 3}

// classOrder sorts a verdict's classification best first: compliant,
// compliant but not preferred, non-compliant, not covered, then not judged.
func classOrder(classification string) int {
	for i, word := range []string{judgement.Compliant, judgement.NotPreferred, judgement.NonCompliant, judgement.NotCovered} {
		if classification == word {
			return i
		}
	}
	return 4
}

// nonEmpty keeps the values that are not empty.
func nonEmpty(values ...string) []string {
	kept := []string{}
	for _, value := range values {
		if value != "" {
			kept = append(kept, value)
		}
	}
	return kept
}

// newerVersion says whether version a is newer than b, comparing the
// numbers in turn ("27.0.1" is newer than "21.0.13.1", "1.8.0_481" than
// "1.8.0_471"). A version that cannot be read sorts last.
func newerVersion(a, b string) bool {
	numbers := func(v string) []int {
		result := []int{}
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r < '0' || r > '9' }) {
			n, _ := strconv.Atoi(part)
			result = append(result, n)
		}
		return result
	}
	na, nb := numbers(a), numbers(b)
	for i := 0; i < len(na) && i < len(nb); i++ {
		if na[i] != nb[i] {
			return na[i] > nb[i]
		}
	}
	return len(na) > len(nb)
}

// policyWord is what a report says of whether a Java installation follows the
// machine's crypto policy. Unknown here means there is no such policy on the
// machine, so there is nothing to follow.
func policyWord(follows scalar.Tri) string {
	switch follows {
	case scalar.Yes:
		return "yes"
	case scalar.No:
		return "no"
	}
	return "not applicable"
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (InstallationFinder) Section() subject.Section { return subject.SectionPlatforms }

// extraRows gives a row for each Java program that was running: a program
// has the answer of the Java installation it runs on, which is in the
// Runtimes table and already counts, so the program's row shows that answer
// and is not counted again (subject.ExtraRow). Programs that listen are in the
// Services table too.
func (f InstallationFinder) extraRows(report *machinereport.Report) []subject.ExtraRow {
	if report.Running == nil {
		return nil
	}
	answers := map[string]machinereport.PQPart{}
	for _, part := range f.Stacks(report) {
		part.ApplyTrust(report.Trust)
		answers[part.File] = part.PQPart
	}
	rows := []subject.ExtraRow{}
	for _, program := range report.Running.JavaPrograms {
		row := subject.ExtraRow{Kind: machinereport.KindProgram, Path: program.Path, Use: javaProgramUse(program)}
		if installation, found := answers[program.Installation]; found {
			row.Name = "Java program " + program.Name + " (on " + installation.What + ")"
			row.Ready = installation.PostQuantum
			row.Reason = "This program runs on " + installation.What + ", and has the same post-quantum answer (see Runtimes). It is not counted again. " + nameSource(program)
		} else {
			row.Name = "Java program " + program.Name
			row.Ready = machinereport.ReadyUnknown
			row.Reason = "Its answer is not known, as the Java installation it runs on was not found. " + nameSource(program)
		}
		if row.Path == "" {
			row.Path = program.Installation
		}
		rows = append(rows, row)
	}
	return rows
}

// javaProgramUse is the IN USE BY cell of a Java program: that it was
// running, and the ports it listens on.
func javaProgramUse(program javareport.Program) string {
	use := "Running"
	if len(program.Ports) > 0 {
		ports := []string{}
		for _, port := range program.Ports {
			ports = append(ports, strconv.Itoa(port))
		}
		use += ", listening on " + strings.Join(ports, ", ")
	}
	return use
}

// nameSource says where a program's name came from, so that a reader can
// judge it.
func nameSource(program javareport.Program) string {
	switch program.NameFrom {
	case "known server":
		return "Dernspur recognises it as " + program.Name + " from how it was started."
	case "jar manifest":
		return "The name is from the manifest of its jar."
	case "jar file name":
		return "The name is from the file name of its jar."
	case "main class":
		return "The name is the class it starts from."
	}
	return ""
}
