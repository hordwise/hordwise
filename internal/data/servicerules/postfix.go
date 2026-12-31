package servicerules

// Postfix, whose settings for groups and versions depend on each other.

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/opensslrules"
	"github.com/hordwise/hordwise/internal/util/vercmp"
)

// PostfixVersion gives the minor and patch numbers of a 3.x version. A
// snapshot has patch 0.
func PostfixVersion(version string) (minor, patch int, known bool) {
	numbers, ok := vercmp.Parse(version)
	if !ok || len(numbers) < 2 || numbers[0] != 3 {
		return 0, 0, false
	}
	if len(numbers) > 2 {
		patch = numbers[2]
	}
	return numbers[1], patch, true
}

// PostfixOnlyMLKEM says whether a value of the first list leaves ML-KEM alone in it, in a
// version that can be given ML-KEM by name.
func PostfixOnlyMLKEM(value, version string) bool {
	minor, _, known := PostfixVersion(version)
	return known && minor >= 10 && opensslrules.OnlyMLKEM(value)
}

// PostfixWords splits a protocols setting into its words.
func PostfixWords(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ':' || r == ',' })
}

// postfixNumbers are the versions' numbers, which can stand for their names
// after ">=" and "<=".
var postfixNumbers = map[string]string{"0300": "SSLv3", "0301": "TLSv1", "0302": "TLSv1.1",
	"0303": "TLSv1.2", "0304": "TLSv1.3"}

// PostfixBound is the version that a word starting with ">=" or "<=" names.
func PostfixBound(version string) string {
	if name, known := postfixNumbers[version]; known {
		return name
	}
	return version
}

// PostfixLeavesTLS13 says whether a protocols setting leaves TLS 1.3 on.
func PostfixLeavesTLS13(value string) bool { return postfixAllows(value, "tlsv1.3") }

// PostfixOnlyTLS13 says whether it leaves nothing else on.
func PostfixOnlyTLS13(value string) bool {
	return PostfixLeavesTLS13(value) && !slices.ContainsFunc(BelowTLS13, func(older string) bool { return postfixAllows(value, older) })
}

// postfixAllows says whether a protocols setting leaves a version on (in small letters):
// not excluded, not outside the bounds, and among the versions listed if it lists them.
func postfixAllows(value, version string) bool {
	order := append(slices.Clone(BelowTLS13), "tlsv1.3")
	place := slices.Index(order, version)
	listed, includes := false, false
	for _, word := range PostfixWords(strings.ToLower(value)) {
		highest, atMost := strings.CutPrefix(word, "<=")
		lowest, atLeast := strings.CutPrefix(word, ">=")
		switch {
		case word == "!"+version:
			return false
		case atMost:
			// Any other number is a version still to come.
			if bound := slices.Index(order, strings.ToLower(PostfixBound(highest))); bound >= 0 && place > bound {
				return false
			}
		case atLeast:
			if place < slices.Index(order, strings.ToLower(PostfixBound(lowest))) {
				return false
			}
		case strings.HasPrefix(word, "!"):
		default:
			listed = true
			includes = includes || word == version
		}
	}
	return !listed || includes
}

// BelowTLS13 are the names of the versions before TLS 1.3, for a setting that
// gives the highest one allowed.
var BelowTLS13 = []string{"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2"}
