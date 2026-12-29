package output

import (
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
)

// TestFindingBullet: a finding has its reasons under it, each on a line of its
// own even where one holds a semicolon, and its level is shown in each format.
func TestFindingBullet(t *testing.T) {
	good := judgement.Finding{Text: "Group: secp256r1 (P-256)", Classification: judgement.Compliant}
	fair := judgement.Finding{Text: "2 methods: a, <b>", Classification: judgement.NotPreferred, Reasons: []string{"3DES: old; slow", "x < y"}}
	bare := judgement.Finding{Text: "MAC: a", Classification: judgement.NotPreferred} // a rule in a user's file with no reason
	for _, c := range []struct {
		finding                     judgement.Finding
		level, text, markdown, page string
	}{
		{good, levelGood, "  * Group: secp256r1 (P-256)\n", "- ✅ Group: secp256r1 (P-256)\n",
			`<td class="ref mark-good">1</td><td>Group: <span class="name">secp256r1</span> (P-256)</td>`},
		{fair, levelFair, "  * 2 methods: a, <b>\n    - 3DES: old; slow\n    - x < y\n", "- ⚠️ 2 methods: a, \\<b\\>\n  - 3DES: old; slow\n  - x \\< y\n",
			`<td>2 methods: a, &lt;b&gt;<ul><li>3DES: old; slow</li><li>x &lt; y</li></ul></td>`},
		{bare, levelFair, "  * MAC: a\n    - not preferred\n", "- ⚠️ MAC: a\n  - not preferred\n", `<td>MAC: a<ul><li>not preferred</li></ul></td>`},
	} {
		if got := compliantLevel(c.finding); got != c.level {
			t.Errorf("%s: level %q, want %q", c.finding, got, c.level)
		}
		draw := func(d *document) { findingBullet(d, c.level, c.finding) }
		wantText(t, "plain text", drawn(document{}, draw), c.text)
		wantText(t, "Markdown", drawn(document{markdown: true}, draw), c.markdown)
		wantInOrder(t, drawn(document{html: true}, draw), c.page)
	}
}

// The script that shortens a page's long cells leaves the reasons in view.
func TestReasonsAreNotShortened(t *testing.T) {
	if !strings.Contains(cellScript, "querySelector('.more, [popover], ul')") {
		t.Error("a cell that holds a list of reasons can be shortened, which hides them")
	}
}

// A verdict has its reasons in a list on a web page, even one alone, and in one pair
// of brackets elsewhere. A reason's own semicolon does not split it.
func TestSeveralReasonsInACell(t *testing.T) {
	reasons := []judgement.Reason{{Primitives: []string{"3DES"}, Text: "old; slow"}, {Primitives: []string{"CBC"}, Text: "a < b"}}
	two := verdictText(judgement.Verdict{Classification: judgement.NonCompliant, Reasons: reasons})
	one := verdictText(judgement.Verdict{Classification: judgement.NonCompliant, Reasons: reasons[:1]})
	for _, c := range []struct{ name, got, want string }{
		{"web page", htmlCell(two), `<span class="bad">non-compliant</span><ul><li>3DES: old; slow</li><li>CBC: a &lt; b</li></ul>`},
		{"web page, one", htmlCell(one), `<span class="bad">non-compliant</span><ul><li>3DES: old; slow</li></ul>`},
		{"text", oneLine(plainVerdicts(two)), "non-compliant (3DES: old; slow; CBC: a < b)"},
	} {
		wantText(t, c.name, c.got, c.want)
	}
	// The mark between them goes when the whole report is written.
	table := printable(drawn(document{markdown: true}, func(d *document) { mdTable(d, [][]string{{"NAME", "V"}, {"x", two}}, true) }))
	wantInOrder(t, table, "(3DES: old; slow; CBC: a ")
	wantNone(t, table, reasonSplit)
}

// Every way of making a "Policy compliance" cell gives a list on a web page of
// whatever it says beside the verdict, and one line in text.
func TestCellsOfSeveralItems(t *testing.T) {
	verdict := func(reasons ...string) judgement.Verdict {
		v := judgement.Verdict{Classification: judgement.NonCompliant}
		for _, reason := range reasons {
			v.Reasons = append(v.Reasons, judgement.Reason{Text: reason})
		}
		return v
	}
	d := drawing{text: &document{}}
	const bad = `<span class="bad">non-compliant</span>`
	for _, c := range []struct{ cell, text, page string }{
		{policyColumn(verdict("a", "b"), nil), "non-compliant (a; b)", bad + "<ul><li>a</li><li>b</li></ul>"},
		{policyColumn(verdict("a"), []string{"x", "y"}), "non-compliant (a); also allowed (non-compliant): x, y", bad + "<ul><li>a</li><li>also allowed (non-compliant): x, y</li></ul>"},
		{policyColumn(verdict(), []string{"x"}), "non-compliant; also allowed (non-compliant): x", bad + "<ul><li>also allowed (non-compliant): x</li></ul>"},
		{rootVerdict(verdict("a", "b")), "non-compliant (a; b)", bad + "<ul><li>a</li><li>b</li></ul>"},
		{d.ExtraReasonsCell(verdict("a", "b")), "non-compliant (a; b)", bad + "<ul><li>a</li><li>b</li></ul>"},
		{d.ClassCell(judgement.NonCompliant, []string{"a", "b"}), "non-compliant (a; b)", bad + "<ul><li>a</li><li>b</li></ul>"},
		{d.AddReason(d.VerdictCell(verdict("a")), "not offered"), "non-compliant (a; not offered)", bad + "<ul><li>a</li><li>not offered</li></ul>"},
		{d.AddReason(d.VerdictCell(verdict()), "not offered"), "non-compliant (not offered)", bad + "<ul><li>not offered</li></ul>"},
		{d.CellList("key "+d.VerdictCell(verdict("a")), "signature "+d.VerdictCell(verdict("b", "c"))),
			"key non-compliant (a); signature non-compliant (b; c)",
			"<ul><li>key " + bad + "<ul><li>a</li></ul></li><li>signature " + bad + "<ul><li>b</li><li>c</li></ul></li></ul>"},
	} {
		wantText(t, "text", oneLine(plainVerdicts(c.cell)), c.text)
		wantText(t, "web page", printable(htmlCell(c.cell)), c.page)
	}
}

// A verdict beside a value, in square brackets, lists its reasons under it too.
func TestReasonsBesideAValue(t *testing.T) {
	two := judgement.Verdict{Classification: judgement.NonCompliant, Reasons: []judgement.Reason{{Text: "a"}, {Text: "b (c)"}}}
	one := judgement.Verdict{Classification: judgement.NonCompliant, Reasons: two.Reasons[:1]}
	const bad = `<span class="bad">non-compliant</span>`
	for _, c := range []struct{ cell, text, page string }{
		{"RSA" + withVerdict(two), "RSA [non-compliant] (a; b (c))", "RSA [" + bad + "]<ul><li>a</li><li>b (c)</li></ul>"},
		{"RSA" + withVerdict(one), "RSA [non-compliant] (a)", "RSA [" + bad + "]<ul><li>a</li></ul>"},
		{"XTS (256 (bits) key)" + withVerdict(one), "XTS (256 (bits) key) [non-compliant] (a)", "XTS (256 (bits) key) [" + bad + "]<ul><li>a</li></ul>"},
		{"RSA" + withVerdict(judgement.Verdict{}), "RSA", "RSA"},
		{"RSA" + withVerdict(judgement.Verdict{Classification: judgement.NonCompliant}), "RSA [non-compliant]", "RSA [" + bad + "]"},
		// Not at the end, inside other brackets, and two verdicts: left on one line.
		{"RSA" + withVerdict(two) + ", root", "RSA [non-compliant] (a; b (c)), root", "RSA [" + bad + "] (a; b (c)), root"},
		{"CA (key" + withVerdict(two) + ", signature SHA-1 (old))", "CA (key [non-compliant] (a; b (c)), signature SHA-1 (old))",
			"CA (key [" + bad + "] (a; b (c)), signature SHA-1 (old))"},
		{"key" + withVerdict(two) + ", signature" + withVerdict(two), "key [non-compliant] (a; b (c)), signature [non-compliant] (a; b (c))",
			"key [" + bad + "] (a; b (c)), signature [" + bad + "] (a; b (c))"},
	} {
		wantText(t, "text", printable(oneLine(plainVerdicts(c.cell))), c.text)
		wantText(t, "web page", printable(htmlCell(c.cell)), c.page)
		// The same in a table of labels and values, as a certificate's is.
		details := drawn(document{html: true}, func(d *document) { htmlTable(d, [][]string{{"Key:", c.cell}}, false) })
		wantInOrder(t, printable(details), `<th scope="row">Key:</th><td>`+c.page+"</td>")
	}
}

// A date in a table's cell stays on one line; one inside a longer name may wrap.
func TestDatesStayWhole(t *testing.T) {
	const date = `<span class="date">2036-03-21</span>`
	for cell, want := range map[string]string{
		"2036-03-21":             date,
		"2036-03-21 (expired)":   date + " (expired)",
		"a < b (2036-03-21)":     "a &lt; b (" + date + ")",
		"2036-03-21, 2036-03-21": date + ", " + date,
		"backup-2036-03-21.tar":  "backup-2036-03-21.tar",
		"12036-03-21":            "12036-03-21",
	} {
		wantText(t, cell, htmlCell(cell), want)
	}
}

// Something not assessed has its reason in a list too. An answer, which is marked like
// a verdict but is not the policy's, keeps its brackets.
func TestWhichBracketsAreReasons(t *testing.T) {
	for cell, want := range map[string]string{
		notAssessed("expired"):                   "not assessed<ul><li>expired</li></ul>",
		"RSA" + notAssessedSuffix("own"):         "RSA [not assessed against the policy]<ul><li>own</li></ul>",
		notAssessed(""):                          "not assessed",
		classText(judgement.Compliant, ""):       `<span class="good">compliant</span>`,
		markVerdict(levelGood, "Ready") + " (a)": `<span class="good">Ready</span> (a)`,
		"plain (a)":                              "plain (a)",
	} {
		wantText(t, cell, printable(htmlCell(cell)), want)
	}
}
