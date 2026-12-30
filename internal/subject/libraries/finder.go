// Package libraries is the cryptography libraries as a finder (see
// subject.Finder): OpenSSL, LibreSSL, GnuTLS, NSS, libssh, wolfSSL and the
// rest, whether found in the system's library folders or by the disk search
// (in a bundled copy, built into a program, or an SSH program with its own
// cryptography).
//
// This package works only from the report, so a saved one is judged in the same way:
// what each library can do (abilities.go), the readiness parts (readiness.go), the
// verdicts, the rows of the tables of software and the CBOM components (this file), and
// the OpenSSL settings files (config.go). Finding the libraries, what needs them and
// which package owns each is in scan/host/collectors/libraries.
package libraries

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/dernspur/dernspur/internal/data/catalogue"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/util/vercmp"
)

// Name is the finder's name.
const Name = "library"

// Finder is the cryptography libraries as a finder. It holds nothing.
type Finder struct{}

var (
	_ subject.Finder    = Finder{}
	_ subject.Tabled    = Finder{}
	_ subject.Providing = Finder{}
)

var _ subject.Referring = Finder{}

// MachineRefs says a machine depends on these components (subject.Referring).
func (Finder) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "library:"}}
}

var _ subject.Replacing = Finder{}

// replacedStacks are the TLS and SSH libraries, by the start of their file
// names.
var replacedStacks = map[string]struct{ name, protocol string }{
	"libcrypto.": {"OpenSSL", machinereport.AnswerTLS},
	"libgnutls.": {"GnuTLS", machinereport.AnswerTLS},
	"libnss3.":   {"NSS", machinereport.AnswerTLS},
	"libssh.":    {"libssh", machinereport.AnswerSSH},
}

// ReplacedStack says which TLS or SSH library a file name is
// (subject.Replacing).
func (Finder) ReplacedStack(fileName string) (name, protocol string, ok bool) {
	for prefix, library := range replacedStacks {
		if strings.HasPrefix(fileName, prefix) {
			return library.name, library.protocol, true
		}
	}
	return "", "", false
}

func (Finder) Name() string { return Name }

func (Finder) Present(report *machinereport.Report) bool {
	return len(report.Libraries) > 0 || report.Running != nil && len(report.Running.Replaced) > 0
}

// Judge classifies the libraries. Only those with primitives are
// classified: for the others (GnuTLS, NSS and so on) the built-in policy has
// no version rules yet, and saying "not covered" for each would only be
// noise.
func (Finder) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.Libraries {
		library := &report.Libraries[i]
		if len(library.Primitives) == 0 {
			continue
		}
		verdict := classify(report, c, library.Name, library.Capabilities, library.Primitives)
		f.Judge(softwarereport.PartLibrary, library.Path, verdict)
		f.NoteItem(softwarereport.LibraryItem(*library), verdict)
	}
	if report.Running == nil {
		return
	}
	// An old copy that programs still run is as much a risk as one on the disk.
	for _, old := range report.Running.Replaced {
		if len(old.Primitives) == 0 {
			continue // it could not be read, or the policy has no rule for it
		}
		verdict := classify(report, c, old.Name, old.Capabilities, old.Primitives)
		f.Judge(softwarereport.PartReplacedLibrary, old.Path, verdict)
		f.NoteItem(replacedItem(old), verdict)
	}
}

// classify gives the policy's verdict on a library, by what it can do.
func classify(report *machinereport.Report, c subject.Classifier, name string, capabilities, primitives []string) judgement.Verdict {
	if slices.Contains(primitives, catalogue.SSHClientPQ) || slices.Contains(primitives, catalogue.SSHServerPQ) {
		// The rule for SSH programs goes by what they have in general. One
		// that has only a key exchange the policy file does not trust is
		// judged by that instead.
		if own := catalogue.SSHKeyEstablishmentMethodsOf(capabilities); !report.Trust.HasKEM(own) {
			primitives = own
		}
	}
	return c.Classify(subject.ProtocolMachine, name, primitives)
}

// replacedItem names an old copy in the findings: "Library: OpenSSL 3.0.2 (old
// copy, still running, /usr/lib/libcrypto.so.3)".
func replacedItem(old machinereport.ReplacedLibrary) string {
	return "Library: " + strings.TrimSuffix(old.Title(""), ")") + ", " + old.Path + ")"
}

// Rows is what the libraries add to the software tables.
func (f Finder) Rows(report *machinereport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Compliance:     f.compliance(report, v, d),
		RowCompliance:  f.replacedCompliance(report, v, d),
		Findings:       f.findingsShown(report),
		NotFromPackage: f.notFromPackage(report),
		Others:         f.otherLibraries(report),
	}
}

// compliance gives each library's COMPLIANCE cell: its verdict.
func (Finder) compliance(report *machinereport.Report, v *judgement.Report, d subject.Drawing) map[string]string {
	cells := map[string]string{}
	for _, l := range report.Libraries {
		cells[l.Path] = d.PolicyColumn(v.Of(softwarereport.PartLibrary, l.Path), nil)
	}
	return cells
}

// replacedCompliance gives the COMPLIANCE cell of each old copy that has a row.
// One that was not judged says so here: without a cell of its own, its row would
// take the verdict of the new file at the same path.
func (f Finder) replacedCompliance(report *machinereport.Report, v *judgement.Report, d subject.Drawing) map[string]string {
	cells := map[string]string{}
	if report.Running == nil {
		return cells
	}
	for _, old := range report.Running.Replaced {
		name, _, hasRow := f.ReplacedStack(filepath.Base(old.Path))
		if !hasRow {
			continue
		}
		cell := d.PolicyColumn(v.Of(softwarereport.PartReplacedLibrary, old.Path), nil)
		if cell == "" {
			cell = d.NotAssessed("")
		}
		cells[subject.RowKey(old.Title(name), old.Path, "")] = cell
	}
	return cells
}

// findingsShown are all the libraries: the findings list leaves out each one,
// as its row or its line in the table of other libraries says the same. An old
// copy is left out only if it has a row.
func (f Finder) findingsShown(report *machinereport.Report) []string {
	items := []string{}
	for _, l := range report.Libraries {
		items = append(items, softwarereport.LibraryItem(l))
	}
	if report.Running != nil {
		for _, old := range report.Running.Replaced {
			if _, _, hasRow := f.ReplacedStack(filepath.Base(old.Path)); hasRow {
				items = append(items, replacedItem(old))
			}
		}
	}
	return items
}

// notFromPackage gives the libraries no package owns.
func (Finder) notFromPackage(report *machinereport.Report) []string {
	paths := []string{}
	for _, l := range report.Libraries {
		if l.NotFromPackage {
			paths = append(paths, l.Path)
		}
	}
	return paths
}

// title is a library's name and version, as the tables show it.
func title(l softwarereport.Library) string {
	return strings.TrimSpace(l.Name + " " + l.UpstreamVersion)
}

// otherLibraries gives a line of the table of other libraries for each
// library. The report leaves out those the readiness answers count, which
// have a row in the main table. An SSH program that is counted by its settings
// file is left out here, as its row there has the path of that file.
func (Finder) otherLibraries(report *machinereport.Report) []subject.OtherLibrary {
	others := []subject.OtherLibrary{}
	for _, l := range report.Libraries {
		if isSSHProgram(l) && judgedByConfig(report, l) {
			continue
		}
		algorithms, none := catalogue.PostQuantumOnly(l.Capabilities), false
		if l.Name == fipsProviderName && vercmp.Readable(l.UpstreamVersion) {
			// It has the algorithms of the OpenSSL of its own version, as
			// seen in the file of 3.5.10. ML-KEM came to both in 3.5.
			algorithms = catalogue.PostQuantumOnly(catalogue.Of(catalogue.Evidence{Name: "OpenSSL", Version: l.UpstreamVersion}).Capabilities)
			none = len(algorithms) == 0
		}
		others = append(others, subject.OtherLibrary{
			Name: title(l), Purpose: purpose(l), Algorithms: algorithms, NoAlgorithms: none,
			Where: l.Path, OtherNames: len(l.OtherPaths),
			Part: softwarereport.PartLibrary, Item: l.Path,
		})
	}
	return others
}

// fipsProviderName is what libfiles calls OpenSSL's FIPS provider.
const fipsProviderName = "OpenSSL FIPS provider"

// purposes say what the libraries that are not counted in the answers are for.
var purposes = map[string]string{
	"Libgcrypt":               "cryptography for GnuPG and other programs",
	"Nettle":                  "cryptography for GnuTLS and other programs",
	"liboqs":                  "post-quantum algorithms for other libraries",
	"OpenSSL legacy provider": "older algorithms for OpenSSL, such as MD4 and RC4",
	fipsProviderName:          "algorithms for OpenSSL's FIPS mode",
	catalogue.OQSProvider:     "post-quantum algorithms for OpenSSL",
}

// purpose says what a library that is not counted in the answers is for. One that
// has TLS code, or usually has, says why it is not counted.
func purpose(l softwarereport.Library) string {
	switch {
	case l.TLSUnused:
		return "cryptography only, as the programs that need it do not use its TLS"
	case l.Description == softwarereport.WithoutLibssl:
		return "cryptography only, as `libssl.dll` is not beside it"
	case hasNoTLS(l):
		return "cryptography only, without TLS"
	case purposes[l.Name] != "":
		return purposes[l.Name]
	case strings.HasPrefix(l.Name, "OpenSSL") && strings.HasSuffix(l.Name, " provider"):
		return "algorithms for OpenSSL"
	case l.Description != "":
		return l.Description
	}
	return "cryptography for other programs"
}

// ref is the library's reference in the CBOM. It includes the package
// version where there is one, since that is the more exact (RHEL changes
// the package without changing the upstream version).
func ref(l softwarereport.Library) string {
	version := l.UpstreamVersion
	if l.Package != nil {
		version = l.Package.Version
	}
	if version == "" {
		version = "unknown"
	}
	return "library:" + l.Path + "@" + version
}

// linkedByText is how many programs and modules need a library, with the
// first ten: "3 programs or modules: /usr/bin/curl, ...". A popular library
// can have hundreds, so the full list is left to the JSON report.
func linkedByText(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	shown := paths
	if len(shown) > 10 {
		shown = shown[:10]
	}
	text := strconv.Itoa(len(paths)) + " programs or modules: " + strings.Join(shown, ", ")
	if len(paths) > len(shown) {
		text += ", ..."
	}
	return text
}

// AddToCBOM adds a component of type "library" for each library.
func (Finder) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	for _, l := range report.Libraries {
		properties := []subject.Property{{Name: "dernspur:path", Value: l.Path}, {Name: "dernspur:found-by", Value: l.FoundBy}}
		for _, path := range l.OtherPaths {
			properties = append(properties, subject.Property{Name: "dernspur:other-path", Value: path})
		}
		purl := ""
		if l.Package != nil {
			purl = l.Package.PURL
			properties = append(properties, subject.Property{Name: "dernspur:package", Value: l.Package.Name + " " + l.Package.Version})
		}
		for _, capability := range l.Capabilities {
			properties = append(properties, subject.Property{Name: "dernspur:capability", Value: capability})
		}
		if len(l.Primitives) > 0 {
			properties = append(properties, subject.Property{Name: "dernspur:primitives", Value: strings.Join(l.Primitives, ", ")})
		}
		for _, added := range report.OpenSSLProviders {
			if added.Library == l.Path {
				properties = append(properties, subject.Property{Name: "dernspur:openssl-provider", Value: providerText(added)})
			}
		}
		for _, only := range fipsOnly(report, l) {
			properties = append(properties, subject.Property{Name: "dernspur:openssl-fips-only", Value: fipsOnlyText(only)})
		}
		if text := linkedByText(l.LinkedBy); text != "" {
			properties = append(properties, subject.Property{Name: "dernspur:linked-by", Value: text})
		}
		b.AddApplication(subject.ApplicationComponent{
			Ref: ref(l), Name: l.Name, Version: l.UpstreamVersion, PURL: purl, Library: true,
			Description: l.Description, Properties: properties,
		})
	}
}

// Provides links each library that implements a post-quantum key exchange
// to that algorithm's component. It says what the library can do, not
// whether the machine lets it (that is the readiness report's job).
func (Finder) Provides(report *machinereport.Report, b subject.CBOM) {
	for _, l := range report.Libraries {
		if !slices.Contains(l.Capabilities, catalogue.MLKEM) || withoutTLS(l) {
			continue
		}
		switch l.Name {
		case "OpenSSL", "LibreSSL", "GnuTLS", "NSS", "AWS-LC", catalogue.ErlangTLS:
			b.ProvidesPostQuantumTLS(ref(l))
		case "libssh", catalogue.Paramiko, catalogue.AsyncSSH, catalogue.SSHNET, catalogue.PHPSecLib:
			b.ProvidesPostQuantumSSH(ref(l))
		}
	}
}
