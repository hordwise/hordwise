// Package layout holds the pieces of a report that are built from
// subject.Drawing and shared by the subjects: a table of algorithms with
// their verdicts, say. Each is written once here, on top of the Drawing's
// small set of methods, so a subject asks for it and never copies another
// subject's layout, and Drawing itself does not grow for each one (see
// the rule in its documentation).
//
// A function belongs here when two or more subjects draw the same thing.
// It must use only Drawing: anything that has to know the output format
// is a Drawing method instead.
package layout

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// typeCell is a key exchange's type as its cell in a TYPE column: the
// report's words (which the JSON keeps as they are), starting with a capital.
func typeCell(kind string) string {
	first, size := utf8.DecodeRuneInString(kind)
	if size == 0 {
		return kind
	}
	return string(unicode.ToUpper(first)) + kind[size:]
}

// GroupTable writes a table of TLS key exchange groups or curves, with their
// verdicts from v, judged in the given part. As in every table, an ID is next to
// the name it belongs to.
func GroupTable(d subject.Drawing, groups []tlsreport.GroupReport, v *judgement.Report, part string) {
	rows := [][]string{}
	for _, group := range groups {
		rows = append(rows, []string{group.Name, group.ID, typeCell(group.Type), d.VerdictCell(WithoutOwnName(v.Of(part, group.Name), group.Primitives))})
	}
	d.NamedTable(4, []string{"NAME", "ID", "TYPE", d.VerdictColumn()}, rows)
}

// AlgorithmColumns are the column names of a table of algorithms and their
// verdicts.
func AlgorithmColumns(d subject.Drawing) []string {
	return []string{"NAME", d.VerdictColumn()}
}

// VersionsSection starts PROTOCOL VERSIONS, with a sentence for the protocol
// reported on: which ("TLS"), what the versions are ("the scan looked for" or "the
// client offers"), and the only one that can be post-quantum.
func VersionsSection(d subject.Drawing, protocol, which, only string) {
	d.Section("PROTOCOL VERSIONS", "This section lists the versions of "+protocol+" that "+which+". Only "+only+" supports post-quantum key establishment.")
}

// WithoutOwnName is a verdict for a row that names what was judged already: a
// reason about that one primitive does not name it again, so P-256's row says
// "classical fallback" and not "P-256: classical fallback".
//
// primitives are the row's. The hash that an SSH key exchange uses does not count as
// one, but a reason about that hash still names it. A hybrid has two, so its
// reasons say which half they are about. So does a signature scheme with more than one
// reason, as one can be about its hash: "DSA: no longer approved ...", "SHA-1: ...".
func WithoutOwnName(verdict judgement.Verdict, primitives []string) judgement.Verdict {
	own := primitives
	if len(own) > 1 && len(verdict.Reasons) == 1 {
		own = slices.DeleteFunc(slices.Clone(own), func(p string) bool { return strings.HasPrefix(p, "SHA-") })
	}
	if len(own) != 1 {
		return verdict
	}
	reasons := slices.Clone(verdict.Reasons)
	for i := range reasons {
		if slices.Equal(reasons[i].Primitives, own) {
			reasons[i].Primitives = nil
		}
	}
	return judgement.Verdict{Classification: verdict.Classification, Reasons: reasons}
}
