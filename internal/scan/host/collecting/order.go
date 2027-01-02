package collecting

// The readers of a scan, and the order they collect in. The lists of a Set have the
// order that things are found and listed in; what is collected before what follows from
// what each says it needs.

import (
	"slices"
	"strings"
)

// The names of the readers that another needs (see Needing).
const (
	TrustStores         = "trust_stores"
	MachineCertificates = "machine_certificates"
	EncryptionKeys      = "encryption_keys"
	DotNetFramework     = "dotnet_framework"
	SChannel            = "schannel"
)

// Reader is a collector and its name.
type Reader struct {
	// Name is the name of the subject or finder that judges what this reads. A test of the
	// whole program (cmd/hordwise) holds the two lists to each other.
	Name string

	// Collector offers any of the interfaces of this package. The scan asks it for each
	// at the stage that it is about.
	Collector any
}

// Set is everything that reads for a scan.
type Set struct {
	// Finders read kinds of thing that the disk search finds in files, in the order that a
	// file is offered to them.
	Finders []Reader

	// Parts each read one part of the report.
	Parts []Reader
}

// Offering gives the collectors, among these readers, that offer T: one of the interfaces of
// this package. They keep their order.
func Offering[T any](readers []Reader) []T {
	found := []T{}
	for _, reader := range readers {
		if collector, ok := reader.Collector.(T); ok {
			found = append(found, collector)
		}
	}
	return found
}

// All are the finders, and then the readers of parts.
func (set Set) All() []Reader { return slices.Concat(set.Finders, set.Parts) }

// Needing is implemented by a collector that reads what another has collected: the
// machine's certificates are checked against the roots of the trust stores, for example.
//
// Only readers of parts are named. Each is collected after the disk search, when all the
// finders are done, unless a finder needs it: then it is collected before the finders start
// (the .NET Framework's settings, for the .NET program finder), and so is whatever it needs
// itself. The machine, its FIPS mode and, after the disk search, its packages are always
// there.
type Needing interface {
	// Needs are the names of the readers to collect first.
	Needs() []string
}

// needsOf gives the names of what a reader needs.
func needsOf(reader Reader) []string {
	if needing, ok := reader.Collector.(Needing); ok {
		return needing.Needs()
	}
	return nil
}

// CollectingOrder gives the readers of parts in the order to collect them:
// those that a finder needs, for before the disk search, and the rest, for
// after it. Each comes after everything it needs, and otherwise they keep the
// order of the list.
//
// faults says what is wrong with what they say: a name that no reader of a part
// has, or readers that need each other. These are mistakes in the
// program, which a test of the real list looks for. The order is still
// usable: it has every reader once.
func (set Set) CollectingOrder() (beforeSearch, afterSearch []Reader, faults []string) {
	byName := map[string]Reader{}
	for _, part := range set.Parts {
		byName[part.Name] = part
	}

	placed := map[string]bool{} // already in one of the two lists
	var add func(list *[]Reader, reader Reader, waiting []string)

	// addNeeds puts what a reader needs in the list. waiting are the
	// readers, each needed by the one before it, that led here.
	addNeeds := func(list *[]Reader, reader Reader, waiting []string) {
		for _, need := range needsOf(reader) {
			needed, known := byName[need]
			if !known {
				faults = append(faults, reader.Name+" needs "+need+", which reads no part of the report")
				continue
			}
			add(list, needed, waiting)
		}
	}
	add = func(list *[]Reader, reader Reader, waiting []string) {
		if slices.Contains(waiting, reader.Name) {
			faults = append(faults, "these need each other: "+strings.Join(append(slices.Clone(waiting), reader.Name), ", "))
			return
		}
		if placed[reader.Name] {
			return
		}
		addNeeds(list, reader, append(slices.Clone(waiting), reader.Name))
		placed[reader.Name] = true
		*list = append(*list, reader)
	}

	for _, finder := range set.Finders {
		addNeeds(&beforeSearch, finder, nil)
	}
	for _, part := range set.Parts {
		add(&afterSearch, part, nil)
	}
	return beforeSearch, afterSearch, faults
}
