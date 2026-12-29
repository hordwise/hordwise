package output

import (
	"regexp"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/subject/list"
)

// A web report has its outcome apart from the details behind it: the
// findings are one part, the details another, and the notes and problems a
// third. A report that starts again has parts of its own.
func TestWebReportHasParts(t *testing.T) {
	d := &document{html: true}
	for _, title := range []string{"COMPLIANT FINDINGS", "NON-COMPLIANT FINDINGS", "NOT COVERED BY POLICY", "KEY ESTABLISHMENT", "CERTIFICATES", "NOTES", "PROBLEMS"} {
		heading(d, title)
	}
	banner(d, "", "Another")
	heading(d, "KEY ESTABLISHMENT")
	closePart(d)
	got := d.String()
	wantInOrder(t, got,
		"<section class=\"part outcome\">\n<p class=\"part\">Findings</p>\n<details", "1. Compliant findings", "2. Non-compliant findings", "3. Not covered by policy", "</section>",
		"<section class=\"part\">\n<p class=\"part\">Details</p>\n<details", "4. Key establishment", "5. Certificates", "</section>",
		"<section class=\"part outcome\">\n<p class=\"part\">Notes and problems</p>\n<details", "6. Notes", "7. Problems", "</section>",
		"<h1>Another</h1>", "<p class=\"part\">Details</p>", "8. Key establishment", "</section>")
	if opened, closed := strings.Count(got, "<section"), strings.Count(got, "</section>"); opened != 4 || closed != 4 {
		t.Errorf("%d parts opened and %d closed, want 4 of each", opened, closed)
	}

	// The other formats have no parts.
	for name, plain := range map[string]*document{"text": {}, "Markdown": {markdown: true}} {
		heading(plain, "COMPLIANT FINDINGS")
		if strings.Contains(plain.String(), "section") {
			t.Errorf("%s has a part: %s", name, plain)
		}
	}
}

// A machine's leftover findings come after its details, so they are with the
// notes, and there is no part called Findings.
func TestMachineReportParts(t *testing.T) {
	report := &machinereport.Report{DiskSearch: &machinereport.DiskSearch{}, Verdicts: &judgement.Report{NotCovered: []string{"Something new: x"}}}
	page := written(t, func(out *strings.Builder) error { return WriteHostHTML(list.All(), out, report) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page, `<p class="part">Details</p>`, "What was searched", `<p class="part">Notes and problems</p>`, "Not covered by policy", "Problems")
	wantNone(t, page, `<p class="part">Findings</p>`)
}

// A classical certificate's reason does not name
// the algorithm that the value beside it already names.
func TestClassicalReasonNamesNoAlgorithm(t *testing.T) {
	classical := judgement.Reason{Primitives: []string{"RSA"}, Text: judgement.ClassicalCertificateReason}
	padding := judgement.Reason{Primitives: []string{"PKCS1-v1.5"}, Text: "older"}
	verdict := judgement.Verdict{Classification: judgement.NotPreferred, Reasons: []judgement.Reason{classical, padding}}
	want := " [compliant] (classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available; PKCS1-v1.5: older)"
	if got := printable(plainVerdicts(withVerdict(verdict))); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Dernspur's own sentences name a heading as it is written in each format.
func TestSentencesNameHeadingsAsWritten(t *testing.T) {
	const sentence = "The IN USE BY column says so; the PATH column too (see PROBLEMS, CERTIFICATE FILES). NOTES and PATH stay."
	const want = "The In use by column says so; the Path column too (see Problems, Certificate files). NOTES and PATH stay."
	if got := namesInSentenceCase(sentence); got != want {
		t.Errorf("got %q", got)
	}
	wantInOrder(t, drawn(document{}, func(d *document) { note(d, sentence) }), sentence)
	wantInOrder(t, drawn(document{html: true}, func(d *document) { note(d, sentence) }), want)
	wantInOrder(t, drawn(document{markdown: true}, func(d *document) { note(d, sentence) }), want)

	// No section's sentence names another section in capitals on a web page.
	for title, said := range sectionSentences {
		for name := range sectionSentences {
			if sentenceCase(name) == name {
				continue // an abbreviation, such as PRF
			}
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`).MatchString(namesInSentenceCase(said)) {
				t.Errorf("the sentence of %s still says %q: add it to namedInText", title, name)
			}
		}
	}
}

// What is said of an unused library depends on whether the scan could see
// every running program: only then is the library left out of the answer.
func TestUnusedLibraryHelp(t *testing.T) {
	complete, partly := &machinereport.RunningPrograms{Complete: true}, &machinereport.RunningPrograms{}
	sure := htmlCell(capitalise(complete.NoUser() + machinereport.NoLinkedPhrase))
	wantInOrder(t, sure, "This report assumes that the library is unused, and does not count it")
	unsure := htmlCell(capitalise(partly.NoUser() + machinereport.NoLinkedPhrase))
	wantInOrder(t, unsure, "To be safe, the library counts towards")
	wantNone(t, unsure, "does not count it")
	if n := strings.Count(unsure, "popover id="); n != 1 {
		t.Errorf("%d explanations, want 1", n)
	}
}

// The sections of the overview fold away, with the first open, and the answers
// are beside the reasons. An image has no columns for what it is not judged on.
func TestOverviewSections(t *testing.T) {
	page := written(t, func(out *strings.Builder) error { return WriteReadinessHTML(out, fullEstate()) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page, `<details class="section" name="overview" open>`, "<h2>Services (", ">Service<", ">Key establishment<", ">Authentication<", ">PQ readiness<", ">Why<", ">Runs on<",
		`<details class="section" name="overview">`, "<h2>Machines (")
	_, images, found := strings.Cut(page, `<h2>Container images (`)
	images, _, closed := strings.Cut(images, "</details>\n<details class=\"section\"")
	if !found || !closed {
		t.Fatalf("no section of images:\n%s", page)
	}
	wantInOrder(t, images, ">Image<", ">Key establishment<", ">Why<", ">Scanned<")
	wantNone(t, images, "Authentication", ">PQ readiness<", ">Runs on<")
	head, body, _ := strings.Cut(images, "</thead>")
	row, _, _ := strings.Cut(body, "\n</tr>")
	if columns, cells := strings.Count(head, "<th>"), strings.Count(row, "\n  <td"); columns != 7 || cells != columns {
		t.Errorf("%d columns and %d cells, want 7 of each:\n%s", columns, cells, row)
	}
}

// Why the web request was not made is a full sentence.
func TestWebRequestNotMade(t *testing.T) {
	report := tlsExample()
	report.HTTPSNote = "port 14443 is not a common web port. To check it for a redirect, use `--redirect-check on`"
	page := written(t, func(out *strings.Builder) error { return WriteMarkdown(list.All(), out, report) })
	wantInOrder(t, page, "Port 14443 is not a common web port. To check it for a redirect, use `--redirect-check on`.")
}

// The web request is one of the details, so it comes before the notes and
// problems, and once, with one part for the details.
func TestWebRequestIsADetail(t *testing.T) {
	report := tlsExample()
	report.HTTPSNote = "not a web port"
	page := written(t, func(out *strings.Builder) error { return WriteHTML(list.All(), out, report) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page, `<p class="part">Details</p>`, "Certificates</h2>", "HTTPS request</h2>", `<p class="part">Notes and problems</p>`, "Problems</h2>")
	if n := strings.Count(page, `<p class="part">Details</p>`); n != 1 {
		t.Errorf("%d parts called Details, want 1", n)
	}
	if n := strings.Count(page, "HTTPS request</h2>"); n != 1 {
		t.Errorf("%d sections on the web request, want 1", n)
	}
}

// A machine's leftover findings follow every one of its details, so each part
// is there once.
func TestMachinePartsAreNotRepeated(t *testing.T) {
	report := &machinereport.Report{DiskSearch: &machinereport.DiskSearch{},
		// Not used for TLS or SSH, so it is among the other libraries, the last of the details.
		Libraries: []softwarereport.Library{{Name: "Libgcrypt", UpstreamVersion: "1.11.0", Path: "/usr/lib/libgcrypt.so.20"}},
		Verdicts:  &judgement.Report{NonCompliant: judgement.PlainFindings("Something new: x")}}
	page := written(t, func(out *strings.Builder) error { return WriteHostHTML(list.All(), out, report) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page, `<p class="part">Details</p>`, "Other cryptography libraries</h2>", `<p class="part">Notes and problems</p>`, "Other non-compliant findings</h2>", "Problems</h2>")
	if n := strings.Count(page, `<p class="part">`); n != 2 {
		t.Errorf("%d parts, want 2", n)
	}
}
