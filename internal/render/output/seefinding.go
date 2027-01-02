package output

// This file links a verdict in a table to the finding that has the reasons for it:
// "non-compliant (see 2.60)". The reasons can be long, and several rows can share them, so
// the table does not repeat them.
//
// The table comes before the findings, whose numbers are not known yet when it is written. The
// cell has a mark with a number of its own, and linkFindings puts the reference and the link in its
// place once the page is finished. Only a web page has references, so the other formats have no mark.

import (
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"
)

// The characters around the number of a mark. Like those of a popup (popup.go) they mean nothing in
// ordinary text, and printable removes any left over. A scanned name that held them on purpose could
// at most link to one of the report's own findings.
const (
	seeStart = "\uE00D"
	seeEnd   = "\uE00E"
)

// findingLinks are the findings of a page that something links to.
type findingLinks struct {
	numbers map[string]int // the number of each, by its report and name
	refs    map[int]string // the reference of each that has been written, by its number
	next    int            // the number of the finding about to be written, 0 if nothing links to it
}

// findingKey tells the findings of one report from those of another on the same page, as two
// machines can have a service of the same name.
func findingKey(text *document, name string) string {
	return strconv.Itoa(text.refPart) + "\x1f" + name
}

// seeFinding is the mark to put after a verdict, for the finding with this name. It is "" in the
// formats that have no references.
func seeFinding(text *document, name string) string {
	if !text.html {
		return ""
	}
	links := &text.seen
	if links.numbers == nil {
		links.numbers, links.refs = map[string]int{}, map[int]string{}
	}
	key := findingKey(text, name)
	if links.numbers[key] == 0 {
		links.numbers[key] = len(links.numbers) + 1
	}
	return seeStart + strconv.Itoa(links.numbers[key]) + seeEnd
}

// nameNextFinding says which finding is written next, for the links to it.
func nameNextFinding(text *document, name string) {
	text.seen.next = text.seen.numbers[findingKey(text, name)]
}

// findingID is the id attribute of the finding being written, whose reference is ref. It is "" if
// nothing links to the finding.
func findingID(text *document, ref string) string {
	number := text.seen.next
	text.seen.next = 0
	if number == 0 {
		return ""
	}
	text.seen.refs[number] = ref
	return fmt.Sprintf(` id="finding-%d"`, number)
}

// seeMark finds a mark.
var seeMark = regexp.MustCompile(seeStart + "([0-9]+)" + seeEnd)

// cutSeeFinding takes the mark off the end of a cell, to be written as it is: the functions that
// draw a cell's text would remove it.
func cutSeeFinding(value string) (before, mark string, found bool) {
	at := seeMark.FindAllStringIndex(value, -1)
	if len(at) == 0 || at[len(at)-1][1] != len(value) {
		return value, "", false
	}
	from := at[len(at)-1][0]
	return value[:from], value[from:], true
}

// linkFindings replaces each mark of a finished page with the reference of its finding, as a link.
// A mark whose finding was never written is removed.
func linkFindings(text *document, page string) string {
	if !strings.Contains(page, seeStart) {
		return page
	}
	return seeMark.ReplaceAllStringFunc(page, func(mark string) string {
		number, _ := strconv.Atoi(strings.Trim(mark, seeStart+seeEnd))
		ref := text.seen.refs[number]
		if ref == "" {
			return ""
		}
		return fmt.Sprintf(` (see <a href="#finding-%d">%s</a>)`, number, html.EscapeString(ref))
	})
}
