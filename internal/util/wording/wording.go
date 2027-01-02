// Package wording holds small helpers for the sentences hordwise writes,
// so that every report says things the same way.
package wording

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// Count writes a number with a noun that agrees with it: "1 server",
// "3 servers", "0 servers". The plural is the noun with "s" added, or "es"
// after a noun ending in "s" ("3 processes"), which is right for every
// noun hordwise counts; one that is not would need its own case here.
func Count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "s") {
		return strconv.Itoa(n) + " " + noun + "es"
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// Advice comes between a reason and what can be done about it ("... switches
// TLS 1.3 off. To reduce this risk: allow TLSv1.3"). It says "reduce" and not
// "fix", as only the reader knows whether the risk matters where the software
// is used. Reports draw the advice on a line of its own.
const Advice = ". To reduce this risk: "

// Code puts a value from the scanned machine in backticks, which web pages and Markdown
// draw as code. A backtick in the value, which hardly any file or command has, is shown as
// an apostrophe, as it would end the code early and could pair with another.
func Code(value string) string { return "`" + strings.ReplaceAll(value, "`", "'") + "`" }

// Were is "was" for one and "were" for any other number, to go after
// Count: "1 line was", "3 lines were".
func Were(n int) string {
	if n == 1 {
		return "was"
	}
	return "were"
}

// Are is "is" for one and "are" for any other number, to go after Count:
// "1 line is", "3 lines are".
func Are(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

// List writes names as a sentence does: "a", "a and b", "a, b and c".
func List(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	last := len(names) - 1
	return strings.Join(names[:last], ", ") + " and " + names[last]
}

// minRun is how many numbers in a row are written as a run. Two are as short written out.
const minRun = 3

// Runs writes numbers in order, each once, with those that follow one another as one item:
// "22", "443", "61000 to 61027".
func Runs(numbers []int) []string {
	sorted := slices.Clone(numbers)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	items := []string{}
	for from := 0; from < len(sorted); {
		to := from
		for to+1 < len(sorted) && sorted[to+1] == sorted[to]+1 {
			to++
		}
		if to-from+1 < minRun {
			to = from // on its own, and the next one after it
			items = append(items, strconv.Itoa(sorted[from]))
		} else {
			items = append(items, strconv.Itoa(sorted[from])+" to "+strconv.Itoa(sorted[to]))
		}
		from = to + 1
	}
	return items
}

// ListOr is List with "or": "a, b or c".
func ListOr(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	last := len(names) - 1
	return strings.Join(names[:last], ", ") + " or " + names[last]
}

// CompareNames says which of two names a list gives first, as cmp.Compare
// does: in any case, and with the numbers in them compared as numbers, so that
// port 443 comes before port 8443, and 192.0.2.9 before 192.0.2.10.
func CompareNames(a, b string) int {
	a, b = strings.ToLower(a), strings.ToLower(b)
	for a != "" && b != "" {
		numberA, restA := leadingNumber(a)
		numberB, restB := leadingNumber(b)
		if numberA == "" || numberB == "" {
			if a[0] != b[0] {
				return cmp.Compare(a[0], b[0])
			}
			a, b = a[1:], b[1:]
			continue
		}
		// Without zeros in front, the longer number is the larger one. (They are
		// not converted, as a name can hold more digits than an int does.)
		numberA, numberB = strings.TrimLeft(numberA, "0"), strings.TrimLeft(numberB, "0")
		if order := cmp.Or(cmp.Compare(len(numberA), len(numberB)), cmp.Compare(numberA, numberB)); order != 0 {
			return order
		}
		a, b = restA, restB
	}
	return cmp.Compare(len(a), len(b))
}

// leadingNumber splits off the digits that a text starts with.
func leadingNumber(text string) (number, rest string) {
	rest = strings.TrimLeft(text, "0123456789")
	return text[:len(text)-len(rest)], rest
}

// UpperFirst gives a phrase a capital first letter, as a sentence has. It is for
// Hordwise's own phrases, which start with a plain letter.
func UpperFirst(words string) string {
	if words == "" {
		return words
	}
	return strings.ToUpper(words[:1]) + words[1:]
}
