package libraries

// What each library can do. A record holds what was seen of a library
// (softwarereport.LibraryEvidence); package catalogue says what follows from it.

import (
	"slices"

	"github.com/dernspur/dernspur/internal/data/catalogue"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/subject"
)

var (
	_ subject.Answering = Finder{}
	_ subject.Able      = Finder{}
)

// evidence puts what was seen of a library in the catalogue's form.
func evidence(name, version string, seen softwarereport.LibraryEvidence) catalogue.Evidence {
	return catalogue.Evidence{Name: name, Version: version,
		LookedFor: seen.LookedFor, FoundInFile: seen.FoundInFile, BuiltWith: seen.BuiltWith}
}

// AnswerEntries works out what each library can do, and each old copy that
// programs still run.
func (Finder) AnswerEntries(report *machinereport.Report) {
	for i := range report.Libraries {
		l := &report.Libraries[i]
		can := catalogue.Of(evidence(l.Name, l.UpstreamVersion, l.LibraryEvidence))
		l.Capabilities, l.Primitives = can.Capabilities, can.Primitives
		if hasNoTLS(*l) {
			l.Capabilities = slices.DeleteFunc(l.Capabilities, func(c string) bool { return c == catalogue.TLS13 })
		}
	}
	if report.Running == nil {
		return
	}
	for i := range report.Running.Replaced {
		old := &report.Running.Replaced[i]
		can := catalogue.Of(evidence(old.Name, old.Version, old.LibraryEvidence))
		old.Capabilities, old.Primitives = can.Capabilities, can.Primitives
	}
}

// Abilities lists what each library can do.
func (Finder) Abilities(report *machinereport.Report) []machinereport.Ability {
	list := []machinereport.Ability{}
	for _, l := range report.Libraries {
		list = append(list, machinereport.Ability{Part: softwarereport.PartLibrary, Item: l.Path, Name: l.Name, Version: l.UpstreamVersion,
			Capabilities: l.Capabilities, Primitives: l.Primitives})
	}
	return list
}
