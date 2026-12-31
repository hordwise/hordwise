package output

// These tests check the readiness report (hordwise report) in text and Markdown.

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/judge/estate"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// readinessReport is a small readiness report, worst first as estate.Build
// sorts it.
func readinessReport() *estate.Report {
	return &estate.Report{
		Source: "results.jsonl",
		Made:   time.Date(2026, 12, 12, 8, 30, 0, 0, time.UTC),
		Services: []estate.Item{
			{Name: "old.example:443", ProtocolName: "HTTPS", Answer: estate.No, Reasons: []estate.Line{{Text: "no TLS 1.3 (newest accepted is TLS 1.2)"}},
				Summary: judgement.Summary{KeyEstablishment: judgement.Line{State: "No PQ", Reason: "no post-quantum key establishment"}, Authentication: judgement.Line{State: "Classical"}, Status: judgement.Line{State: "Key establishment not ready"}},
				RunsOn:  "box", RunsOnAnswer: estate.Partly, RunsOnKeyEstablishment: "PQ in some software"},
			{Name: "ready.example:443", ProtocolName: "HTTPS", Answer: estate.Yes, Reasons: []estate.Line{{Text: "accepts X25519MLKEM768"}},
				Summary: judgement.Summary{KeyEstablishment: judgement.Line{State: "PQ only"}, Authentication: judgement.Line{State: "PQ"}, Status: judgement.Line{State: "Ready"}}},
		},
		Machines: []estate.Item{{Name: "box", OperatingSystem: "Debian 13", Answer: estate.Partly,
			Answers: machinereport.NewAnswers(machinereport.AnswerTLS, estate.No, machinereport.AnswerSSH, estate.Yes, machinereport.AnswerCertificate, estate.No),
			Summary: judgement.Summary{KeyEstablishment: judgement.Line{State: "PQ in some software"}, Authentication: judgement.Line{State: "Classical"}, Status: judgement.Line{State: "Key establishment not ready"}},
			Reasons: []estate.Line{{Text: "TLS: OpenSSL 1.1.1 too old"}}, Serves: []string{"old.example:443"},
			CertificateLines: []estate.Line{{Text: "web.example (used by nginx, running): RSA 2048", Paths: []string{"/etc/web.pem"}}}}},
		NotScanned: []string{"gone.example port 443: refused"},
	}
}

func TestReadinessText(t *testing.T) {
	var out strings.Builder
	if err := WriteReadinessText(list.All(), &out, readinessReport()); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"HORDWISE POST-QUANTUM READINESS REPORT\n===========================",
		"Results file:  results.jsonl",
		"Made:          2026-12-12 08:30:00 UTC",
		"KEY ESTABLISHMENT  NO PQ  ENCRYPTION OPTIONAL  CLASSICAL PREFERRED  UNKNOWN  PQ WITH FALLBACK  PQ ONLY  TOTAL",
		"KEY ESTABLISHMENT  NO PQ  PQ IN SOME SOFTWARE  UNKNOWN  PQ IN ALL SOFTWARE  TOTAL",
		"PQ READINESS  KEY ESTABLISHMENT NOT READY  UNKNOWN  AUTHENTICATION NOT READY  READY  TOTAL",
		headed("SERVICES"),
		"SERVICE            PROTOCOL  KEY ESTABLISHMENT  AUTHENTICATION  PQ READINESS",
		"old.example:443    HTTPS     No PQ              Classical       Key establishment not ready",
		// The summary's reason only repeats "No PQ".
		"Key establishment not ready  no TLS 1.3 (newest accepted is TLS 1.2)  box\n",
		// With no reason from the summary, the key exchange's own.
		"Ready                        accepts X25519MLKEM768",
		"  box (Debian 13)",
		"Key establishment:  PQ in some software",
		"Authentication:     Classical",
		"PQ readiness:       Key establishment not ready",
		"TLS:                not ready",
		"Serves:             old.example:443",
		"    Certificates and SSH keys found:",
		"      * TLS: OpenSSL 1.1.1 too old",
		"      * web.example (used by nginx, running): RSA 2048\n        /etc/web.pem",
		"NOT SCANNED",
		"  * gone.example port 443: refused",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	if strings.Index(text, "old.example:443    HTTPS") > strings.Index(text, "ready.example") {
		t.Error("the servers without post-quantum should come first")
	}
	// No clients or images: no section for them.
	if strings.Contains(text, "CLIENTS") || strings.Contains(text, "CONTAINER IMAGES") {
		t.Errorf("an empty optional section is shown:\n%s", text)
	}
}

// TestReadinessEmpty: a results file with nothing in it says so, with the
// same placeholder as every report.
func TestReadinessEmpty(t *testing.T) {
	var out strings.Builder
	_ = WriteReadinessText(list.All(), &out, &estate.Report{Source: "empty.jsonl"})
	text := out.String()
	for _, want := range []string{headed("SERVICES") + "\n  This section lists every service", "None were found.", "No scans of services in the results file.", "Run `hordwise host`"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
}

func TestReadinessMarkdown(t *testing.T) {
	var out strings.Builder
	if err := WriteReadinessMarkdown(list.All(), &out, readinessReport()); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"# Hordwise post-quantum readiness report", "## Services", "## Machines", "### box (Debian 13)", "## Not scanned",
		"| old.example:443 | HTTPS | ❌ **No PQ** |", "| ready.example:443 | HTTPS | ✅ PQ only |",
		"- **Key establishment:** ⚠️ PQ in some software",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the Markdown lacks %q:\n%s", want, text)
		}
	}
}

// TestReadinessHostileNames: names, banners and reasons come from the
// machines scanned. In Markdown none of them may start a heading, a link,
// an image, raw HTML, a code span or a new table cell, and no format may
// pass a control code on.
func TestReadinessHostileNames(t *testing.T) {
	hostile := "evil\n# Heading\n[click](javascript:alert(1)) ![pic](http://e.example/x.png) <script>alert(1)</script> `code | cell \x1b[2J \r \u009b *bold* _it_ ~~gone~~ &amp; \\"
	item := estate.Item{Name: hostile, ProtocolName: hostile, Answer: estate.No, Reasons: []estate.Line{{Text: hostile}}, RunsOn: hostile, Serves: []string{hostile},
		Summary: judgement.Summary{KeyEstablishment: judgement.Line{Reason: hostile}},
		TPM:     hostile, Answers: machinereport.NewAnswers(machinereport.AnswerCertificate, estate.No), CertificateLines: []estate.Line{{Text: hostile, Paths: []string{hostile}}}}
	report := &estate.Report{Source: hostile, Services: []estate.Item{item}, Machines: []estate.Item{item},
		Clients: []estate.Item{item}, Images: []estate.Item{item}, NotScanned: []string{hostile}}

	var text strings.Builder
	_ = WriteReadinessText(list.All(), &text, report)
	if strings.Contains(text.String(), "\x1b") {
		t.Error("the text passes control codes to the terminal")
	}

	// The web page and CSV may be looked at in a terminal too (cat, less).
	var page, table strings.Builder
	_ = WriteReadinessHTML(&page, report)
	_ = WriteReadinessCSV(&table, report)
	for name, written := range map[string]string{"web page": page.String(), "CSV": table.String()} {
		if strings.ContainsAny(written, "\x1b\r\u009b") || !strings.Contains(written, "evil") {
			t.Errorf("the %s passes control codes on, or lost the name", name)
		}
	}

	var out strings.Builder
	_ = WriteReadinessMarkdown(list.All(), &out, report)
	markdown := out.String()
	for _, bad := range []string{"\x1b", "\n# Heading", "](javascript", "![pic]", "<script>", "`code", "*bold*", "_it_", "~~gone~~", "&amp;"} {
		// An escaped character has a backslash before it, so only a match
		// with no backslash in front is a problem.
		if regexp.MustCompile(`(^|[^\\])` + regexp.QuoteMeta(bad)).MatchString(markdown) {
			t.Errorf("the Markdown contains %q unescaped:\n%s", bad, markdown)
		}
	}
	for _, line := range strings.Split(markdown, "\n") {
		if strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "# Hordwise") && !strings.HasPrefix(line, "## ") && !strings.HasPrefix(line, "### evil") {
			t.Errorf("a heading that is not ours: %q", line)
		}
	}
}

// TestFullPageHasTheReadinessOverview: the overview at the top of "report
// --full" as a web page is the readiness page's own, with its boxes of
// totals, search, menus and sortable headings, and its rows link to their
// reports; the plain overview page and the text report share what they can.
func TestFullPageHasTheReadinessOverview(t *testing.T) {
	var full, plain, text strings.Builder
	if err := WriteReadinessFullHTML(list.All(), &full, readinessReport()); err != nil {
		t.Fatal(err)
	}
	_ = WriteReadinessHTML(&plain, readinessReport())
	_ = WriteReadinessFullText(list.All(), &text, readinessReport())

	page, plainPage := withoutBreaks(full.String()), withoutBreaks(plain.String())
	// Every coloured answer is bold (class "answer"), in each of the three columns.
	if odd := regexp.MustCompile(`<td class="(yes|partly|no|unknown)"[^>]*>[^<]*`).FindString(plainPage); odd != "" {
		t.Errorf("an answer that is not bold: %s", odd)
	}
	if !regexp.MustCompile(`<td class="answer (yes|partly|no)">(PQ|Classical)`).MatchString(plainPage) {
		t.Error("no authentication answer in bold")
	}
	for _, want := range []string{
		`class="overview"`, `class="total"`, `id="search"`, `id="show"`, `id="key-establishment"`, `id="overall"`,
		`<a href="#overview-S">Services (2)</a>`, `<details class="facts guide"><summary>How to read this report</summary>`,
		`<button type="button">Ref</button>`, `<button type="button">Service</button>`, "old.example:443",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the full page lacks %q", want)
		}
		if !strings.Contains(plainPage, want) {
			t.Errorf("the readiness page lacks %q", want)
		}
	}
	// The page has one script, the one its policy names (see scriptHash),
	// and it holds the overview's.
	if !strings.Contains(page, "sha256-"+scriptHash) || !strings.Contains(pageScript, overviewScript) {
		t.Error("the page script does not include the overview's")
	}
	if strings.Count(page, "<div")-strings.Count(page, "</div>") != 0 {
		t.Error("the full page's divs are not balanced")
	}
	if strings.Contains(text.String(), `id="search"`) {
		t.Error("only the web page has a search box")
	}
}

// TestOverviewRowsLinkToTheirReports: a row with a report is a link to it,
// a row without one is only its name.
func TestOverviewRowsLinkToTheirReports(t *testing.T) {
	piece, err := overviewHTML(readinessReport(), map[string][]int{"S": {2, 0}, "M": {3}})
	if err != nil {
		t.Fatal(err)
	}
	piece = withoutBreaks(piece)
	for _, want := range []string{`<a href="#part-2">old.example:443</a>`, `<a href="#part-3">box</a>`} {
		if !strings.Contains(piece, want) {
			t.Errorf("the overview lacks %q", want)
		}
	}
	if strings.Contains(piece, "<a href=\"#part-0\"") || strings.Contains(piece, ">ready.example:443</a>") {
		t.Error("a row with no report is linked")
	}
}

// The lists of a row are sentences, so they open over the page and not in the
// narrow column. What was scanned is escaped in them, and a setting is code.
func TestLinesPopup(t *testing.T) {
	got := numberPopups(string(linesPopup("2 reasons", "<box>", refLines("M1", "r", []estate.Line{{Text: "a <b>"}, {Text: "set `ssl_protocols`"}}))))
	wantInOrder(t, got, `popovertarget="list-1"`, "2 reasons</button>", `<div popover id="list-1" class="popup lines"><h3>&lt;box&gt;: 2 reasons</h3>`,
		`<td class="ref">M1.r1</td><td>a &lt;b&gt;</td>`, `<td class="ref">M1.r2</td><td>set <code>ssl_protocols</code></td>`, `popovertarget="list-1" popovertargetaction="hide">Close</button></div>`)
}

// The path and the advice of a reason have lines of their own in every format
// that is read, as a certificate's path has.
func TestReasonHasLinesOfItsOwn(t *testing.T) {
	reason := estate.Line{Text: "TLS 1.3 is off", Paths: []string{"/etc/web.conf"}, Advice: "allow TLSv1.3"}
	page := string(linesPopup("1 reason", "web", refLines("M1", "r", []estate.Line{reason})))
	wantInOrder(t, page, `TLS 1.3 is off<span class="fix"><span class="path">/etc/web.conf</span></span><span class="fix">To reduce this risk: allow`)
	plain, markdown := &document{}, &document{markdown: true}
	readinessBullet(plain, 2, reason)
	readinessBullet(markdown, 2, reason)
	wantInOrder(t, plain.String(), "* TLS 1.3 is off\n", "/etc/web.conf\n", "To reduce this risk: allow TLSv1.3\n")
	wantInOrder(t, markdown.String(), "- TLS 1.3 is off  \n  /etc/web.conf  \n  To reduce this risk: allow TLSv1.3\n")
	if got := onOneLine([]estate.Line{reason, {Text: "b"}}); got != "TLS 1.3 is off (/etc/web.conf). To reduce this risk: allow TLSv1.3; b" {
		t.Errorf("in one cell: %q", got)
	}
}
