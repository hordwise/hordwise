package output

// The blank lines and drawn lines of a plain text report. A text report has no
// colours, boxes or sizes of letter, which means that only space and lines show
// where one thing ends and the next begins.
//
// Each layout helper says what it is about to write (startBlock), and one rule
// (separated) decides whether a blank line comes first. Nothing else should
// write a blank line between two parts of a section: a report would then have
// two in some places and none in others. The lines are drawn with "=" and "-"
// alone, as every terminal, editor and mail program shows those properly.
//
// Markdown and web pages have spacing of their own, and none of this applies
// to them.

import (
	"bytes"
	"fmt"
	"strings"
)

// ruleWidth is how long the line under a title or a section's heading is: the
// width of the report (lineWidth, which tests change).
const ruleWidth = 105

// blockKind is a kind of thing in a plain text report.
type blockKind int

const (
	blockNone       blockKind = iota // nothing yet, or something that is not listed here
	blockHeading                     // the heading of a section
	blockSubheading                  // the heading of a part of a section
	blockLabel                       // a line that introduces what is below it
	blockNote                        // a paragraph that explains
	blockLine                        // a line of what was found
	blockFacts                       // "Label: value" lines
	blockTable                       // a table with column names
	blockBullet                      // a point of a short list
	blockItem                        // a finding, a problem or a note, which often has several lines
)

// separated says whether a blank line comes between two blocks.
func separated(before, next blockKind) bool {
	switch before {
	case blockNone:
		return next == blockTable
	case blockHeading:
		return true
	case blockSubheading, blockLabel:
		// What a heading or a label is about is right under it, but the names of
		// a table's columns need room, or they look like a second heading.
		return next == blockTable
	case blockLine:
		return next != blockLine && next != blockFacts
	case blockFacts:
		return next != blockLine && next != blockFacts
	case blockBullet:
		return next != blockBullet
	}
	return true // between paragraphs, between tables and between items too
}

// startBlock is called before each block is written, and writes the blank line
// that comes before it, if there is one.
func startBlock(text *document, next blockKind) {
	if text.html || text.markdown {
		return
	}
	if separated(text.lastBlock, next) {
		blankLine(text)
	}
	text.lastBlock = next
}

// blankLine writes an empty line in plain text, unless the last line is empty
// already.
func blankLine(text *document) { blankLines(text, 1) }

// blankLines makes sure that the text ends with this many empty lines. There
// are none at the very start of a document.
func blankLines(text *document, wanted int) {
	if text.Len() == 0 {
		return
	}
	have := 0
	for end := bytes.TrimSuffix(text.Bytes(), []byte("\n")); bytes.HasSuffix(end, []byte("\n")); end = end[:len(end)-1] {
		have++
	}
	for ; have < wanted; have++ {
		fmt.Fprintln(text)
	}
}

// ruled writes a heading with a line of dashes under it, as long as it is.
func ruled(text *document, indent int, words string) {
	margin := strings.Repeat(" ", indent)
	words = oneLine(words)
	fmt.Fprintf(text, "%s%s\n%s%s\n", margin, words, margin, strings.Repeat("-", min(width(words), max(1, ruleWidth-indent))))
}

// columnRules gives the dashes that go under the names of a table's columns:
// each as long as its column is wide, and no longer than fits on a line.
func columnRules(indent int, widths []int) []string {
	rules := make([]string, len(widths))
	for i, wide := range widths {
		rules[i] = strings.Repeat("-", max(1, min(wide, lineWidth-indent)))
		indent += wide + columnGap
	}
	return rules
}
