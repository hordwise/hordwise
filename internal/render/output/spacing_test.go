package output

import (
	"strings"
	"testing"
)

// What comes between two blocks is decided in one place (separated).
func TestSpacingBetweenBlocks(t *testing.T) {
	names, rows := []string{"NAME", "KEY"}, [][]string{{"a", "RSA"}}
	got := drawn(document{}, func(d *document) {
		heading(d, "ONE")
		explain(d, "What it covers.")
		subheading(d, "Part")
		note(d, "Its order.")
		namedTable(d, 4, names, rows)
		noteAt(d, 4, "What a word means.")
		noteAt(d, 4, "Another.")
		subheading(d, "Facts")
		table(d, 4, [][]string{{"File:", "/a"}})
		line(d, 4, "A line.")
		label(d, 4, "Used by")
		namedTable(d, 4, names, rows)
		bullet(d, "short")
		bullet(d, "list")
		heading(d, "TWO")
		writeList(d, "NOTES", "", []string{"n1", "n2"})
	})
	wantText(t, "a report", got, headed("ONE")+`
  What it covers.

  Part
  ----
  Its order.

    NAME  KEY
    ----  ---
    a     RSA

    What a word means.

    Another.

  Facts
  -----
    File:  /a
    A line.

    Used by

    NAME  KEY
    ----  ---
    a     RSA

  * short
  * list


`+headed("TWO")+"\n\n"+headed("NOTES")+`
  This section lists how the scan was done, what it does not cover, and anything else worth knowing.

  * n1

  * n2
`)
	// Markdown and web pages have spacing of their own.
	for _, kind := range []document{{markdown: true}, {html: true}} {
		if text := drawn(kind, func(d *document) { startBlock(d, blockTable) }); text != "" {
			t.Errorf("got %q", text)
		}
	}
}

func TestBlankLines(t *testing.T) {
	for before, want := range map[string]string{"": "", "a\n": "a\n\n\n", "a\n\n": "a\n\n\n", "a\n\n\n": "a\n\n\n", "a\n\n\n\n": "a\n\n\n\n"} {
		if got := drawn(document{}, func(d *document) { d.WriteString(before); blankLines(d, 2) }); got != want {
			t.Errorf("after %q: got %q, want %q", before, got, want)
		}
	}
}

// A drawn line is never wider than the report, however wide the column is.
func TestRulesFitTheReport(t *testing.T) {
	atRealWidth(t)
	rules := columnRules(4, []int{10, 500})
	if len(rules[0]) != 10 || 4+10+columnGap+len(rules[1]) != lineWidth {
		t.Errorf("the lines are %d and %d long", len(rules[0]), len(rules[1]))
	}
	got := drawn(document{}, func(d *document) { ruled(d, 2, strings.Repeat("long/", 60)) })
	if lines := strings.Split(got, "\n"); len(lines[1]) != lineWidth {
		t.Errorf("the line is %d long", len(lines[1]))
	}
}
