package cbom

// This file says where each component was found, in CycloneDX's own field for
// it: evidence.occurrences, which other tools know. The same places are in
// hordwise: properties too, with more about each (who owns a key file, which
// service uses a certificate).
//
// In a CBOM of one machine a place is its path. In a CBOM of several scans the
// same path can be on many machines, so each place also names its machine.

import (
	"slices"

	"github.com/hordwise/hordwise/internal/subject"
)

// occurrencesOf turns the places a subject gives into CycloneDX's. One without
// a path (from a damaged results file) is left out: CycloneDX requires it.
func occurrencesOf(locations []subject.Location) []Occurrence {
	occurrences := []Occurrence{}
	for _, location := range locations {
		if location.Path != "" {
			occurrences = append(occurrences, Occurrence{Location: location.Path, AdditionalContext: location.Context})
		}
	}
	return occurrences
}

// addOccurrences adds places to a component that is in the CBOM already, but
// for those it has: one certificate can be in several files, and each file be
// reported by more than one part of the scan.
func (b *builder) addOccurrences(ref string, occurrences ...Occurrence) {
	position, found := b.index[ref]
	if !found || len(occurrences) == 0 {
		return
	}
	component := &b.bom.Components[position]
	if component.Evidence == nil {
		component.Evidence = &Evidence{}
	}
	for _, occurrence := range occurrences {
		if !slices.Contains(component.Evidence.Occurrences, occurrence) {
			component.Evidence.Occurrences = append(component.Evidence.Occurrences, occurrence)
		}
	}
}

// onMachine gives a copy of the evidence in which each place names its machine:
// "web01", or "web01, Docker container shop".
func onMachine(evidence *Evidence, label string) *Evidence {
	if evidence == nil {
		return nil
	}
	named := &Evidence{}
	for _, occurrence := range evidence.Occurrences {
		if occurrence.AdditionalContext == "" {
			occurrence.AdditionalContext = label
		} else {
			occurrence.AdditionalContext = label + ", " + occurrence.AdditionalContext
		}
		named.Occurrences = append(named.Occurrences, occurrence)
	}
	return named
}
