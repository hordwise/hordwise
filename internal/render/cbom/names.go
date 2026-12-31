package cbom

// This file fits Hordwise's own words to a CBOM: the names of algorithms, which
// other tools match on, and sentences written for a report.

import (
	"regexp"
	"strings"
)

// explanations are how the brackets start that only explain an algorithm's name:
// another name for the curve, that the scheme is old, or what it means in TLS 1.2.
//
// Other brackets stay in the name, as they say which algorithm it is: the key size
// of IKE's "AES-CBC (256-bit key)", and the "(pre-standard number)" that tells a
// draft of ML-KEM from the standard.
var explanations = []string{"P-", "NIST P-", "legacy", "TLS 1.2: ", "used with "}

// exactName splits an algorithm's name into its registered name and Hordwise's
// explanation of it, if it has one: "secp256r1 (P-256)" is "secp256r1" and "P-256".
// The bom-ref keeps both, because two components can have the same name and differ
// in what is explained, such as the curves that a signature scheme allows.
func exactName(name string) (exact, explanation string) {
	before, rest, found := strings.Cut(name, " (")
	if !found || !strings.HasSuffix(rest, ")") {
		return name, ""
	}
	for _, start := range explanations {
		if strings.HasPrefix(rest, start) {
			return before, strings.TrimSuffix(rest, ")")
		}
	}
	return name, ""
}

// sectionPointers find where a note or problem sends its reader to a section of a
// report, which a CBOM does not have: "(see WHAT WAS SEARCHED)", "missing from the
// VPN section", and a sentence such as "The Listening services section shows ...".
var sectionPointers = regexp.MustCompile(` \(see [A-Z][A-Z ]+\)| from the [A-Z][A-Za-z ]* section| The [A-Z][A-Za-z ]* section (?:gives|shows) [^.]*\.?`)

// withoutSections removes those from a sentence.
func withoutSections(sentence string) string {
	return sectionPointers.ReplaceAllString(sentence, "")
}
