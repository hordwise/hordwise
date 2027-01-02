package output

import (
	"strings"
	"testing"
)

// TestSeeFinding: a verdict links to its finding, which is written later, and each report of a
// combined page has its own. A mark with no finding, or one made up by a scanned name, leaves no trace.
func TestSeeFinding(t *testing.T) {
	text := &document{html: true}
	for part := 1; part <= 2; part++ {
		text.refPart, text.refSection, text.refItem = part, 2, 0
		cells := [][]string{{"NAME", verdictColumn},
			{"a", reasonsText("non-compliant", nil) + seeFinding(text, "service a")},
			{"b", reasonsText("non-compliant", nil) + seeFinding(text, "service b")},
			{"c", reasonsText("non-compliant", nil) + seeFinding(text, "never written")},
			{"d" + seeStart + "x" + seeEnd + "e", "compliant"}}
		htmlTable(text, cells, true)
		for _, name := range []string{"service b", "nothing links here", "service a"} {
			nameNextFinding(text, name)
			htmlFindingBullet(text, levelBad, name, []string{"why"})
		}
	}
	var page strings.Builder
	if err := writeHTMLPage(&page, text); err != nil {
		t.Fatal(err)
	}
	got := page.String()
	for _, want := range []string{
		`non-compliant</span> (see <a href="#finding-1">1.2.7</a>)</td>`, `<tr id="finding-1"><td class="ref mark-bad">1.2.7</td>`,
		`non-compliant</span> (see <a href="#finding-2">1.2.5</a>)</td>`, `<tr id="finding-2"><td class="ref mark-bad">1.2.5</td>`,
		`non-compliant</span> (see <a href="#finding-4">2.2.7</a>)</td>`, `<tr id="finding-4"><td class="ref mark-bad">2.2.7</td>`,
		`non-compliant</span></td>`, `<tr><td class="ref mark-bad">1.2.6</td>`, `<td>dxe</td>`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s", want)
		}
	}
	if strings.ContainsAny(got, seeStart+seeEnd) {
		t.Error("a mark is left in the page")
	}
	if seeFinding(&document{}, "service a") != "" || seeFinding(&document{markdown: true}, "service a") != "" {
		t.Error("a mark in a format that has no references")
	}
}
