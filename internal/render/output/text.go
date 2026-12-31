// Package output turns a scan report into something to print.
//
// JSON output needs no code here: the report structures already describe
// their JSON form (see the report.go file in each scanner package). This
// package provides the human-readable text form, which is the default.
//
// The text is laid out as a series of sections, each with a heading and
// then either a table (lined up in columns) or a list of "label: value"
// lines. Everything in the report is shown; nothing is summarised away.
package output

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/report/httpreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/policyinfo"
	"github.com/hordwise/hordwise/internal/judge/estate"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/render/mdtext"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// WriteText writes the report as plain text.
func WriteText(subjects subject.Set, w io.Writer, report *netreport.Service) error {
	// Build the whole text first, then write it in one go. This keeps the
	// functions below simple: they never have to check for write errors.
	text := document{subjects: subjects}
	writeReport(&text, report)
	return writeOut(w, &text)
}

// document is a report being built. Every writeXxx function below adds to
// one, and the layout helpers at the end of this file (heading, table and
// so on) decide how it looks: as plain text, or, when markdown or html is
// set, as Markdown (markdown.go) or a web page (html.go). Because it holds a bytes.Buffer, a document
// can also be written to directly with fmt.Fprintln, which is how the plain
// text lines that need no layout are added.
type document struct {
	bytes.Buffer
	markdown bool // draw Markdown (markdown.go)
	html     bool // draw a web page (html.go)
	machine  bool // the report is of a machine, whose answers have words of their own (howtoread.go)

	// The host report is drawn a topic at a time (topic.go): while a topic is
	// open, the headings the subjects draw are sub-headings of it, and the
	// topic's own heading is written when the first of them is.
	topic topicState

	// For plain text: what was written last, which decides whether a blank
	// line comes before the next thing (spacing.go).
	lastBlock blockKind

	// For a web page: whether a <ul> is open (bullets are grouped into one
	// list), and the title of the page, taken from the report's title.
	inList    bool
	pageTitle string

	// For a web page: the reference given to each row of a list or table,
	// so that people can talk about one of them ("4.7": the seventh row of
	// the fourth section; "2.4.7" in the second report of a combined
	// page). refPart is the report's number in a combined page, refSection
	// the section's, and refItem the last row's within the section.
	refPart, refSection, refItem int

	// For Markdown with a table of contents (the long host report):
	// contents asks for one, contentsAt is where it goes (just before the
	// first section, or -1 until that is written) and sections are the
	// section headings, in order, for its links. See markdown.go.
	contents   bool
	contentsAt int
	sections   []string

	// For a web page: the contents of each report on it, and the one being
	// written (nil before its first section), see frame.go. sectionIDs
	// counts the sections of the page, for their ids. allClosed says that
	// the sections of the report being written all start closed (the host
	// report's do; another report's first section starts open).
	blocks     []*contentsBlock
	block      *contentsBlock
	sectionIDs int
	allClosed  bool
	factsOpen  bool // the folded facts of a report's header are open in the markup (frame.go)

	// For a web page: the accordion of sections (see openSection in
	// html.go). inSection says a section is open in the markup, sectionGroup
	// numbers the report the sections belong to (only one section of a
	// group is open at a time), sectionsInGroup counts the sections written
	// in it so far.
	// inPart is the part of the report that is open (partOf), "" for none.
	inSection       bool
	inPart          string
	sectionGroup    int
	sectionsInGroup int

	// For a web page: inInner says that a sub-section of a topic is open in the markup
	// (openInner in html.go). innerSections counts those of the topic so far, and innerAt is
	// where the first one's <details> tag ends, for a topic that turns out to have only one.
	inInner       bool
	innerSections int
	innerAt       int

	// For Markdown: the link target of each section in sections, and how
	// often each link target has been used so far, as a repeated heading
	// gets "-1", "-2" and so on added (see markdown.go).
	anchors []string
	slugs   map[string]int

	// combined is set while the reports of a combined document are
	// written (combined.go): each is under a heading naming its server or
	// client, so its own title is left out.
	combined bool

	// warned says that the warning to share with care is written, and
	// hasToolbar that a web page has its toolbar. A document has one of each,
	// however many reports are in it (a server's report can hold those of its
	// HTTP/3 service and of a redirect's target): the script finds the search
	// box by its id, and a second one would do nothing.
	warned, hasToolbar bool

	// For a plain text table too wide to line up: how wide a column may be
	// and still share the main line with the first, and how wide the first
	// may grow there. 0 means shortColumn and firstColumn (wrap.go).
	widestShort, widestFirst int

	// http3 is set while the report of a web server is drawn that has a scan of
	// its HTTP/3 service inside it: the summary lines then point to that one's
	// own (summaryLines), so that they are not taken to cover both.
	http3 *netreport.Service

	// explained are the messages already explained in this section of a text or
	// Markdown report (explainBelow).
	explained map[string]bool

	// sectionTitle is the title of the section being written, in capitals (helpEntry.sections).
	sectionTitle string

	// lastDetail, if set, writes one more section of details. The subject that draws
	// a report ends it with its notes and problems, so this is called just before
	// them, once (writeLastDetail).
	lastDetail func()

	// subjects are what draws each protocol's and each section's part of
	// the report (see subject.Set).
	subjects subject.Set
}

// writeOut writes a finished report, with any control characters left in
// it replaced (see printable).
func writeOut(w io.Writer, text *document) error {
	if text.html {
		return writeHTMLPage(w, text)
	}
	out := text.String()
	if text.markdown && text.contents && text.contentsAt >= 0 && len(text.sections) > 1 {
		out = out[:text.contentsAt] + mdContents(text.sections, text.anchors) + out[text.contentsAt:]
	}
	if text.markdown {
		// The layout helpers each start and end with a blank line, so a
		// few places have two or three in a row. Markdown ignores the
		// extras, but the file reads better without them.
		for strings.Contains(out, "\n\n\n") {
			out = strings.ReplaceAll(out, "\n\n\n", "\n\n")
		}
	}
	out = printable(out)
	if !text.markdown {
		out = wrapLines(out)
	}
	_, err := io.WriteString(w, out)
	return err
}

// writeReport writes one server's report. If an HTTPS redirect was
// followed, the report on the server it points to follows, under a
// banner (and so on, for a chain of redirects).
func writeReport(text *document, report *netreport.Service) {
	writeSummary(text, report)
	v := serverVerdicts(report)
	text.http3 = report.QUICScan
	// The web request made after the scan is not part of any protocol, but it is
	// one of the details, so it goes before the notes and problems.
	text.lastDetail = func() {
		if report.HTTPS != nil {
			writeHTTPS(text, report.HTTPS)
		} else if report.HTTPSNote != "" {
			section(text, "HTTPS REQUEST")
			table(text, 2, [][]string{{"Not made:", fullSentence(report.HTTPSNote)}})
		}
	}
	// The protocols that are subjects draw themselves.
	for _, s := range text.subjects.Standalone(report) {
		s.Draw(report, v.Of(s.Name()), v, drawing{text})
	}
	text.http3 = nil
	writeLastDetail(text) // unless a subject's notes have written it
	if report.QUICScan != nil {
		quic := report.QUICScan.Target
		banner(text, fmt.Sprintf("QUIC (HTTP/3): %s UDP PORT %s", strings.ToUpper(quic.Host), quic.Port),
			fmt.Sprintf("QUIC (HTTP/3): %s UDP port %s", quic.Host, quic.Port))
		writeReport(text, report.QUICScan)
	}
	if report.RedirectScan != nil {
		next := report.RedirectScan.Target
		banner(text, fmt.Sprintf("REDIRECT TARGET: %s PORT %s", strings.ToUpper(next.Host), next.Port),
			fmt.Sprintf("Redirect target: %s port %s", next.Host, next.Port))
		writeReport(text, report.RedirectScan)
	}
}

// writeLastDetail writes the document's lastDetail, unless it is written already.
func writeLastDetail(text *document) {
	if write := text.lastDetail; write != nil {
		text.lastDetail = nil
		write()
	}
}

// writeHTTPS writes the result of the web request made after a TLS scan,
// including where a redirect points and whether it was scanned.
func writeHTTPS(text *document, report *httpreport.Report) {
	section(text, "HTTPS REQUEST")
	rows := [][]string{{"Requested:", report.Requested}}
	if report.Status != "" {
		rows = append(rows, []string{"Answer:", report.Status})
	}
	if report.Location != "" {
		rows = append(rows, []string{"Redirects to:", report.Location})
		rows = append(rows, []string{"Redirect type:", httpreport.SourceText(report.LocationSource)})
	} else if report.Status != "" {
		rows = append(rows, []string{"Redirects to:", "none found"})
	}
	if report.RedirectNote != "" {
		rows = append(rows, []string{"Target scanned:", scannedAnswer(report.RedirectNote)})
	}
	if report.HTTP3 != "" {
		rows = append(rows, []string{"HTTP/3:", http3Text(report.HTTP3)})
	} else if report.Status != "" {
		rows = append(rows, []string{"HTTP/3:", "not advertised"})
	}
	if report.HTTP3Note != "" {
		rows = append(rows, []string{"HTTP/3 scanned:", scannedAnswer(report.HTTP3Note)})
	}
	if report.Problem != "" {
		rows = append(rows, []string{"Problem:", report.Problem})
	}
	table(text, 2, rows)
}

// scannedAnswer turns the scan's note on a further server into a yes or a no with its
// reason: "scanned: see ..." and "not scanned: ...". A note that
// starts with neither says why a server was not scanned.
func scannedAnswer(note string) string {
	if where, ok := strings.CutPrefix(note, "scanned: "); ok {
		return "yes. " + fullSentence(where)
	}
	return "no. " + fullSentence(strings.TrimPrefix(note, "not scanned: "))
}

// http3Text says where a server advertises HTTP/3, from its Alt-Svc entry. The
// entry itself is in the JSON report.
func http3Text(advert string) string {
	host, port, err := httpreport.HTTP3Target(advert)
	switch {
	case err != nil:
		return "advertised, but the address could not be read: " + advert
	case host != "":
		return "advertised on " + host + ", UDP port " + port
	}
	return "advertised on UDP port " + port
}

// targetText names what was scanned, with the address its name led to. A target
// given by its address is not followed by the same address again.
func targetText(target netreport.Target) string {
	text := target.Host + " port " + target.Port.String()
	given, err := netip.ParseAddr(target.Host)
	if used, usedErr := netip.ParseAddr(target.IPAddress); err == nil && usedErr == nil && given == used {
		return text
	}
	return text + " (IP address " + target.IPAddress + ")"
}

// writeSummary writes the lines at the top: what was scanned, and when.
func writeSummary(text *document, report *netreport.Service) {
	title(text, "HORDWISE SERVICE REPORT")
	writeHeader(text, [][]string{
		{"Target:", targetText(report.Target)},
		{"Protocol:", report.ProtocolName},
		{"Detection:", report.ProtocolDetection},
		{"Scanned:", fmt.Sprintf("%s, took %.1f seconds", report.ScanStarted.Format("2006-01-02 15:04:05 MST"), report.ScanDurationSeconds)},
		{policyLabel, policyText(serverVerdicts(report).Policy)},
		{notTrustedLabel, notTrustedText(report.Trust)},
	}, []headline{{"Target:", ""}, {"Protocol:", ""}, {"Scanned:", "scanned "}}, "Scan details")
}

// ---------------------------------------------------------------------------
// Security policy
// ---------------------------------------------------------------------------

// policyText describes the policy used, for the summary at the top.
func policyText(info *policyinfo.Info) string {
	if info == nil {
		return "(none)"
	}
	text := info.Name
	if info.Version != "" {
		text += ", version " + info.Version
	}
	return text + " (" + info.Source + ")"
}

// notTrustedLabel is the row that says which algorithms the policy file does
// not trust, which every report has near its top, so that a reader sees why
// its answers are stricter than Hordwise's own. It is left out (writeHeader)
// when there are none.
const notTrustedLabel = "Not trusted:"

// policyLabel is the row that names the policy, near the top of every report.
const policyLabel = "Policy:"

// notTrustedText is that row: "lattice (ML-KEM, ML-DSA, sntrup761), by the
// policy file: weakened in January". It is "" if there are none.
func notTrustedText(trust judgement.Trust) string {
	texts := []string{}
	for _, entry := range trust.DoNotTrust() {
		name := entry.Name
		if members := catalogue.FamilyMembers(name); len(members) > 0 {
			name += " (" + strings.Join(members, ", ") + ")"
		}
		texts = append(texts, name+", by the policy file: "+entry.Reason)
	}
	return strings.Join(texts, "; ")
}

// noneFound stands in for an empty list of findings.
const noneFound = "None were found."

// noneButProblems stands in for an empty list of findings when the scan had
// problems, as the list may be empty only because of them. A web page or Markdown
// writes the heading it names as "Problems" (namesInSentenceCase).
const noneButProblems = "None were found, but the scan had problems and may have missed some. See the PROBLEMS section below."

// weakFirst says how the non-compliant findings are ordered, where some are weak today and
// others only fail because of a future quantum computer.
const weakFirst = "Weaknesses that do not need a quantum computer are listed first."

// writeFindings writes the policy findings: everything compliant, then
// everything non-compliant, and anything the policy does not cover. These
// go near the top of each report because they are what most readers are
// looking for. The good news comes first (the user's choice, 2026-12-12).
//
// If the scan had problems, "none" may only mean "none found so far", so
// the reader is pointed at the problems.
func writeFindings(text *document, v *judgement.Report, problems []string) {
	section(text, "COMPLIANT FINDINGS")
	switch {
	case len(v.Compliant) == 0 && len(problems) > 0:
		note(text, noneButProblems)
	case len(v.Compliant) == 0:
		note(text, noneFound)
	}
	for _, finding := range v.Compliant {
		findingBullet(text, compliantLevel(finding), finding)
	}

	section(text, "NON-COMPLIANT FINDINGS")
	if len(v.NonCompliant) > 0 && !v.NonCompliant[0].FutureOnly && v.NonCompliant[len(v.NonCompliant)-1].FutureOnly {
		note(text, weakFirst) // the order is not plain to see
	}
	switch {
	case len(v.NonCompliant) == 0 && len(problems) > 0:
		note(text, noneButProblems)
	case len(v.NonCompliant) == 0:
		note(text, noneFound)
	}
	for _, finding := range v.NonCompliant {
		findingBullet(text, levelBad, finding)
	}
	// What the scan could not find out, and gaps in the policy, are only worth a section when there are some.
	writeList(text, "COULD NOT BE JUDGED", "", v.NotJudged)
	writeList(text, "NOT COVERED BY POLICY", "", v.NotCovered)
}

// readableNotes gives the notes a readable report shows: all of them but
// the explanation of "quantum-vulnerable" (policy.QuantumNote), which
// defines a word rather than saying anything about the scan. Readers of a
// post-quantum report know the word, the summary lines say what is at
// risk, and the README explains it; the JSON report keeps the note for
// programs reading the results (the user's choice, 2026-12-11).
func readableNotes(notes []string) []string {
	kept := []string{}
	for _, n := range notes {
		if !strings.HasPrefix(n, policy.QuantumMeaning) {
			kept = append(kept, n)
		}
	}
	return kept
}

// ---------------------------------------------------------------------------
// Layout helpers
// ---------------------------------------------------------------------------

// banner writes a heading for a whole part of the report, above the
// section headings. It is used for reports with more than one part (SQL
// Server's two ways of starting TLS). It is given twice: in capitals for
// plain text, which marks headings that way, and in sentence case for
// Markdown and the web page, which have headings of their own.
func banner(text *document, capitals, title string) {
	if text.html {
		htmlHeading(text, 1, title)
		return
	}
	if text.markdown {
		mdHeading(text, 1, title)
		return
	}
	title = oneLine(capitals)
	blankLines(text, 2)
	text.lastBlock = blockHeading
	fmt.Fprintln(text, strings.Repeat("#", width(title)+4))
	fmt.Fprintln(text, "# "+title+" #")
	fmt.Fprintln(text, strings.Repeat("#", width(title)+4))
}

// heading starts a new section.
func heading(text *document, title string) {
	if text.topic.open() {
		nestedHeading(text, title, 3)
		return
	}
	topLevelHeading(text, title)
}

// topLevelHeading starts a section of the report. Its title is in capitals.
func topLevelHeading(text *document, title string) {
	text.explained = nil // each section explains what its own tables say
	text.sectionTitle = title
	if text.html {
		htmlHeading(text, 2, title) // in sentence case there
		return
	}
	if text.markdown {
		mdHeading(text, 2, sentenceCase(title))
		return
	}
	blankLines(text, 2)
	text.lastBlock = blockHeading
	fmt.Fprintln(text, oneLine(title))
	fmt.Fprintln(text, strings.Repeat("=", ruleWidth))
}

// subheading starts a part of a section. Its title is written as it is: it can
// be a name or a path.
func subheading(text *document, title string) {
	if text.topic.open() {
		nestedHeading(text, title, 4)
		return
	}
	if text.html {
		htmlHeading(text, 3, title)
		return
	}
	if text.markdown {
		mdHeading(text, 3, title)
		return
	}
	startBlock(text, blockSubheading)
	ruled(text, 2, title)
}

// table writes rows lined up in columns, each line indented by the given
// number of spaces. An empty table is shown as "None were found."
func table(text *document, indent int, rows [][]string) {
	if text.html {
		htmlTable(text, rows, false)
		return
	}
	if text.markdown {
		mdTable(text, rows, false)
		explainBelow(text, indent, rows)
		return
	}
	plainTable(text, indent, rows, false, nil)
	explainBelow(text, indent, rows)
}

// plainTable is table in plain text: lined up in columns if that fits the
// line width, and otherwise laid out by wideTable, which says what headed
// and brief are.
func plainTable(text *document, indent int, rows [][]string, headed bool, brief func(row []string) bool) {
	indent = text.topic.indented(indent)
	padding := strings.Repeat(" ", indent)
	switch {
	case len(rows) == 0:
		startBlock(text, blockLine)
	case headed:
		startBlock(text, blockTable)
	default:
		startBlock(text, blockFacts)
	}
	if len(rows) == 0 {
		fmt.Fprintf(text, "%sNone were found.\n", padding)
		return
	}
	safe := make([][]string, len(rows))
	for i, row := range rows {
		for _, cell := range row {
			safe[i] = append(safe[i], oneLine(plainVerdicts(cell)))
		}
	}
	widths := columnWidths(safe)
	if !fits(indent, widths) {
		wideTable(text, indent, safe, headed, brief)
		return
	}
	if headed {
		safe = slices.Insert(safe, 1, columnRules(indent, widths))
	}

	// tabwriter lines up columns separated by tab characters. The
	// numbers say: no minimum width, tab width 0, at least 2 spaces
	// between columns, pad with spaces.
	// A row with fewer cells than the others (a key that could not be read,
	// with a note in place of its details) gets empty ones, as a column ends
	// at the first row that lacks it, and those below would not line up.
	most := 0
	for _, cells := range safe {
		most = max(most, len(cells))
	}
	var lines strings.Builder
	columns := tabwriter.NewWriter(&lines, 0, 0, 2, ' ', 0)
	for _, cells := range safe {
		fmt.Fprintf(columns, "%s%s%s\n", padding, strings.Join(cells, "\t"), strings.Repeat("\t", most-len(cells)))
	}
	columns.Flush()
	for line := range strings.Lines(lines.String()) {
		fmt.Fprintln(text, strings.TrimRight(line, " \n"))
	}
}

// headedTable is table for rows whose first row is a heading line (the
// column names). Plain text shows it like any other row; Markdown makes it
// the heading row of the table.
func headedTable(text *document, indent int, rows [][]string) {
	if text.html {
		htmlTable(text, rows, true)
		return
	}
	if text.markdown {
		mdTable(text, rows, true)
		explainBelow(text, indent, rows)
		return
	}
	plainTable(text, indent, rows, true, nil)
	explainBelow(text, indent, rows)
}

// namedTable is headedTable for rows with column names given apart from
// them: the names go over the rows, or "None were found." is shown alone if
// there are no rows. Every table of several columns has names, so a
// reader never has to guess what a column holds (and Markdown, which
// needs a heading row, never gets an empty one).
func namedTable(text *document, indent int, names []string, rows [][]string) {
	if len(rows) == 0 {
		table(text, indent, nil)
		return
	}
	headedTable(text, indent, append([][]string{names}, rows...))
}

// briefTable is namedTable where, in plain text too wide for columns, the
// rows that brief picks show only their main line (and any reasons with
// their verdict). The web page and Markdown show every cell of every row.
func briefTable(text *document, indent int, names []string, rows [][]string, brief func(row []string) bool) {
	if text.html || text.markdown || len(rows) == 0 {
		namedTable(text, indent, names, rows)
		return
	}
	plainTable(text, indent, append([][]string{names}, rows...), true, brief)
	explainBelow(text, indent, rows)
}

// verdictColumn is the name of the column that holds the policy's verdict
// in every table. It says whose rules are meant, as other columns hold what
// protocols and libraries can do. It is not "POLICY" alone, which was confused with
// the system's crypto policy.
const verdictColumn = "POLICY COMPLIANCE"

// title writes the title at the top of a report.
func title(text *document, words string) {
	if text.combined {
		return
	}
	// The warning comes first, above the title, so that it is the first thing
	// read, and only once in a document (see document.warned).
	if text.html {
		writeWarning(text)
	} else {
		writePlainWarning(text)
	}
	if text.html {
		capitalised := strings.ToUpper(words[:1]) + strings.ToLower(words[1:])
		if text.pageTitle == "" {
			text.pageTitle = capitalised
		}
		htmlHeading(text, 1, capitalised)
		return
	}
	if text.markdown {
		capitalised := strings.ToUpper(words[:1]) + strings.ToLower(words[1:])
		mdAnchor(text, capitalised) // counted, so a section of the same name gets "-1"
		fmt.Fprintln(text, "# "+mdtext.Escape(capitalised))
		return
	}
	fmt.Fprintln(text, strings.Repeat("=", ruleWidth))
	fmt.Fprintln(text, words)
	fmt.Fprintln(text, strings.Repeat("=", ruleWidth))
	text.lastBlock = blockHeading
}

// explain writes the short sentence under a section's heading that says
// what the section is about, for a reader new to the subject.
func explain(text *document, sentence string) {
	if text.markdown {
		// A blank line after it too, so a list that follows starts on
		// its own, as after a heading.
		fmt.Fprintf(text, "\n%s\n\n", markdownEscape(namesInSentenceCase(sentence)))
		return
	}
	note(text, sentence)
}

func note(text *document, line string) {
	noteAt(text, 2, line)
}

// noteList is a note made of separate points, as a list.
func noteList(text *document, points []string) {
	if len(points) == 0 {
		return
	}
	if text.html {
		closeList(text)
		fmt.Fprintln(text, `<ul class="note">`)
		for _, point := range points {
			fmt.Fprintf(text, "<li>%s</li>\n", htmlText(namesInSentenceCase(point)))
		}
		fmt.Fprintln(text, "</ul>")
		return
	}
	if text.markdown {
		fmt.Fprintln(text)
	}
	for _, point := range points {
		bulletAt(text, 2, point)
	}
}

// noteAt is note indented like the table it explains, in plain text. On
// the web page a note is grey: grey text explains the report (what a
// section covers, what a column means), black text is what was found.
func noteAt(text *document, indent int, line string) {
	if text.html {
		htmlParagraph(text, "note", namesInSentenceCase(line))
		return
	}
	if text.markdown {
		fmt.Fprintf(text, "\n%s\n", markdownEscape(namesInSentenceCase(line)))
		return
	}
	startBlock(text, blockNote)
	fmt.Fprintln(text, strings.Repeat(" ", text.topic.indented(indent))+oneLine(line))
}

// label writes a line that introduces the table or list below it, indented
// by the given number of spaces in plain text.
func label(text *document, indent int, line string) {
	if text.html {
		htmlParagraph(text, "label", line)
		return
	}
	if text.markdown {
		fmt.Fprintf(text, "\n**%s**\n", markdownEscape(line))
		return
	}
	startBlock(text, blockLabel)
	fmt.Fprintln(text, strings.Repeat(" ", text.topic.indented(indent))+oneLine(line))
}

// line writes one line of ordinary text, indented by the given number of
// spaces in plain text. In Markdown each line is a paragraph of its own.
func line(text *document, indent int, words string) {
	if text.html {
		htmlParagraph(text, "", words)
		return
	}
	if text.markdown {
		fmt.Fprintf(text, "\n%s\n", markdownVerdicts(words))
		return
	}
	startBlock(text, blockLine)
	fmt.Fprintln(text, strings.Repeat(" ", text.topic.indented(indent))+oneLine(plainVerdicts(words)))
}

// bullet writes one bullet point of a list.
func bullet(text *document, line string) {
	bulletAt(text, 2, line)
}

// bulletAt is bullet indented by the given number of spaces in plain text,
// for a list under a subheading.
func bulletAt(text *document, indent int, line string) {
	if text.html {
		htmlBullet(text, namesInSentenceCase(line))
		return
	}
	if before, fix, found := strings.Cut(line, wording.Advice); found { // the advice has a line of its own
		bulletLines(text, indent, before+".", adviceLabel+fix)
		return
	}
	bulletLines(text, indent, line)
}

// placesBullet is a bullet for a finding with each place it was found on a line of its own.
func placesBullet(text *document, finding judgement.Finding) {
	switch {
	case len(finding.Places) == 0 && text.html:
		bullet(text, finding.String())
	case len(finding.Places) == 0:
		bulletLinesAs(text, blockItem, 2, finding.String())
	case text.html:
		htmlPlaces(text, finding.Text, finding.Places)
	default:
		bulletLinesAs(text, blockItem, 2, finding.Text, finding.Places...)
	}
}

// readinessBullet is a bullet for a reason or a certificate, in plain text or
// Markdown: its path and its advice have lines of their own.
func readinessBullet(text *document, indent int, line estate.Line) {
	bulletLinesAs(text, blockItem, indent, line.Text, append(slices.Clone(line.Paths), adviceLine(line))...)
}

// adviceLine is the advice of a line with its label, "" if it has none.
func adviceLine(line estate.Line) string {
	if line.Advice == "" {
		return ""
	}
	return adviceLabel + line.Advice
}

// bulletLines is a bullet in plain text or Markdown with more lines under its
// first, leaving out those that are "".
func bulletLines(text *document, indent int, first string, under ...string) {
	bulletLinesAs(text, blockBullet, indent, first, under...)
}

// bulletLinesAs is bulletLines for the given kind of list: blockItem has a blank
// line between its points in plain text, and blockBullet has none.
func bulletLinesAs(text *document, kind blockKind, indent int, first string, under ...string) {
	under = slices.DeleteFunc(slices.Clone(under), func(line string) bool { return line == "" })
	if text.markdown {
		fmt.Fprint(text, "- "+markdownVerdicts(namesInSentenceCase(first)))
		for _, line := range under { // two spaces at the end of a line are Markdown's line break
			fmt.Fprint(text, "  \n  "+markdownVerdicts(namesInSentenceCase(line)))
		}
		fmt.Fprintln(text)
		return
	}
	startBlock(text, kind)
	margin := strings.Repeat(" ", text.topic.indented(indent))
	fmt.Fprintf(text, "%s* %s\n", margin, oneLine(plainVerdicts(first)))
	for _, line := range under {
		fmt.Fprintf(text, "%s  %s\n", margin, oneLine(plainVerdicts(line)))
	}
}

// findingBullet writes one of the findings, with each of its reasons on a line
// of its own under it, and shows its level (levelGood, levelFair or levelBad) as
// the host report's tables do:
//
//   - plain text: an ordinary bullet, as in every other list;
//   - Markdown: the level's symbol at the start of the line, so the list
//     can be read at a glance ("✅ Key exchange: ...");
//   - a web page: the reference in the level's colour.
//
// The colour is never the only sign: the section's heading says which list it
// is, and what is compliant but not preferred has a reason under it.
func findingBullet(text *document, level string, finding judgement.Finding) {
	reasons := finding.Reasons
	if finding.Classification == policy.NotPreferred && len(reasons) == 0 {
		reasons = []string{notPreferredReason}
	}
	if text.html {
		htmlFindingBullet(text, level, finding.Text, reasons)
		return
	}
	if text.markdown {
		fmt.Fprintln(text, "- "+markdownSymbols[level]+" "+markdownVerdicts(finding.Text))
		for _, reason := range reasons {
			fmt.Fprintln(text, "  - "+markdownVerdicts(reason))
		}
		return
	}
	startBlock(text, blockItem)
	margin := strings.Repeat(" ", text.topic.indented(2))
	fmt.Fprintf(text, "%s* %s\n", margin, oneLine(plainVerdicts(finding.Text)))
	for _, reason := range reasons {
		fmt.Fprintf(text, "%s  - %s\n", margin, oneLine(plainVerdicts(reason)))
	}
}

// compliantLevel is the level of one of the compliant findings.
func compliantLevel(finding judgement.Finding) string {
	if finding.Classification == policy.NotPreferred {
		return levelFair
	}
	return levelGood
}

// printable replaces control characters with spaces, keeping line breaks.
// Names, banners and certificate fields come from the machines scanned
// (in listening mode, from anyone who connects). Left in, control codes
// could make the terminal change its title, clear the screen or write
// over lines of the report. It also removes any verdict marks left over
// (verdict.go), and names the characters that would reorder the text
// (showDirection).
func printable(text string) string {
	return showDirection(strings.Map(func(r rune) rune {
		if r >= 0xE000 && r <= 0xE00C {
			return -1 // a verdict mark (verdictStart, reasonSplit, ...) or a popup mark (popup.go)
		}
		if r != '\n' && (r < ' ' || (r >= 0x7f && r < 0xa0)) {
			return ' '
		}
		return r
	}, text))
}

// showDirection writes the invisible characters that change the direction of
// the text after them as their number: "{U+202E}". Left in, one in a
// certificate's name makes it read as another name on the screen. A name in
// a right-to-left script needs none of them to be shown properly.
//
// The curly brackets are safe in every format: a web page or a Markdown file
// can be cleaned after its text was escaped, when "<U+202E>" would be a tag
// and "[U+202E]" could start a link.
func showDirection(text string) string {
	changes := func(r rune) bool { return unicode.Is(unicode.Bidi_Control, r) }
	if !strings.ContainsFunc(text, changes) {
		return text
	}
	var out strings.Builder
	for _, r := range text {
		if changes(r) {
			fmt.Fprintf(&out, "{U+%04X}", r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}

// oneLine is printable for one value in a table or list: line breaks are
// replaced too, so a value can neither start a line of its own nor break
// the columns.
func oneLine(text string) string {
	return printable(strings.ReplaceAll(text, "\n", " "))
}

// writeList writes a section of bullet points, with a sentence under the
// heading saying what the section covers: the one given, or else the
// section's usual one (sectionSentences), if it has one. An
// empty list is left out, except PROBLEMS, which says that none were found: that the
// scan had no problems is worth saying.
func writeList(text *document, title, sentence string, items []string) {
	if len(items) == 0 && title != "PROBLEMS" {
		return
	}
	heading(text, title)
	if sentence == "" {
		sentence = sectionSentence(title)
	}
	if sentence != "" {
		explain(text, sentence)
	}
	if len(items) == 0 {
		note(text, noneFound)
	}
	for _, item := range items {
		text.lastBlock = blockItem // each has a blank line before it
		bullet(text, item)
	}
}

// yesNo turns true/false into "yes"/"no".
func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

// noneIfEmpty shows "(none)" instead of a blank. The rule for every report:
// "(none)" is an empty value (Package: (none)); "None were found." is a table,
// list or section where the scan looked and found nothing (table writes it
// itself).
func noneIfEmpty(value string) string {
	if value == "" {
		return "(none)"
	}
	return value
}
