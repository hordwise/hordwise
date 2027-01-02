package output

// Tests of the parts of the host report that depend on what the scan could
// see: who uses a file, how complete that is, copies, and what was searched.

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/httpreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/list"
)

func hostText(t *testing.T, report *machinereport.Report) string {
	t.Helper()
	return written(t, func(out *strings.Builder) error { return WriteHostText(list.All(), out, report) })
}

func TestTableTitles(t *testing.T) {
	const libraries = 0
	for _, c := range []struct {
		group, ready, answered, listed, shared, only int
		want                                         string
	}{
		{libraries, 1, 2, 0, 0, 0, "T (1 of 2 ready)"},
		{libraries, 0, 0, 3, 0, 0, "T (3 with no post-quantum effect seen)"},
		{libraries, 1, 2, 3, 0, 0, "T (1 of 2 ready, 3 more with no post-quantum effect seen)"},
		{libraries, 0, 0, 0, 4, 0, "T (4, answered by the Java they run on)"},
		{libraries, 1, 2, 0, 4, 0, "T (1 of 2 ready, 4 more, answered by the Java they run on)"},
		{libraries, 0, 0, 3, 4, 0, "T (3 with no post-quantum effect seen, 4 more, answered by the Java they run on)"},
		{settingGroup, 0, 2, 0, 0, 0, "T (2 holding back post-quantum key establishment)"},
		{settingGroup, 0, 0, 3, 0, 0, "T (3 with no effect seen)"},
		{settingGroup, 0, 2, 3, 0, 0, "T (2 holding back post-quantum key establishment, 3 with no effect seen)"},
		{settingGroup, 0, 2, 3, 0, 1, "T (2 holding back post-quantum key establishment, 3 with no effect seen, 1 allowing post-quantum key establishment only)"},
		{settingGroup, 0, 0, 0, 0, 1, "T (0 holding back post-quantum key establishment, 1 allowing post-quantum key establishment only)"},
	} {
		if got := tableTitle(c.group, "T", c.ready, c.answered, c.listed, c.shared, c.only); got != c.want {
			t.Errorf("got  %q\nwant %q", got, c.want)
		}
	}
}

func TestAddBeforeFix(t *testing.T) {
	for _, c := range []struct{ reason, want string }{
		{"", "New."}, {"Old", "Old. New."}, {"Old.", "Old. New."}, {"Old. To reduce this risk: do it", "Old. New. To reduce this risk: do it"},
	} {
		if got := addBeforeFix(c.reason, "New."); got != c.want {
			t.Errorf("%q: got %q, want %q", c.reason, got, c.want)
		}
	}
}

func TestUsedByUnusedLibrary(t *testing.T) {
	whole := &machinereport.DiskSearch{WholeDisk: true, LinkFiles: 5}
	for name, c := range map[string]struct {
		path, use string
		search    *machinereport.DiskSearch
		want      string
	}{
		"linked":               {"/lib/a.so", machinereport.UseLinked, whole, "No running program uses it, but installed software links to it: curl"},
		"not linked":           {"/lib/a.so", machinereport.UseNotSeen, whole, "No running program uses it, and no installed software was found that links to it"},
		"part of the disk":     {"/lib/a.so", machinereport.UseNotSeen, &machinereport.DiskSearch{LinkFiles: 5}, "No running program uses it, but installed software may link to it, as the disk was not fully searched"},
		"no programs searched": {"/lib/a.so", machinereport.UseNotSeen, &machinereport.DiskSearch{WholeDisk: true}, "No running program uses it, but installed software may link to it, as the disk was not fully searched"},
		"no search":            {"/lib/a.so", machinereport.UseNotSeen, nil, "No running program uses it, but installed software may link to it, as the disk was not fully searched"},
		"a program":            {"/bin/a", machinereport.UseNotSeen, whole, "Not running"},
	} {
		part := machinereport.PQPart{Path: c.path, Use: c.use, Programs: []string{"curl"}}
		if got := usedByText(&document{}, &machinereport.Report{DiskSearch: c.search}, part); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func numbers(n int) []int {
	all := []int{}
	for i := range n {
		all = append(all, 2*(n-i)) // the highest first, to be sorted, and none in a row
	}
	return all
}

func names(n int) []string {
	all := []string{}
	for i := range n {
		all = append(all, "p"+string(rune('a'+i)))
	}
	return all
}

func TestRunningBy(t *testing.T) {
	page, text := &document{html: true}, &document{}
	cell := func(d *document, part machinereport.PQPart) string { return runningByText(d, part) }
	short := machinereport.PQPart{Programs: names(5), Ports: []int{443, 25}}
	if got := cell(page, short); got != "pa, pb, pc, pd, pe; listening on 25, 443" {
		t.Errorf("a short list has a button: %q", got)
	}
	if got := cell(page, machinereport.PQPart{Programs: names(2)}); got != "pa, pb" {
		t.Errorf("no ports: %q", got)
	}
	if got := cell(page, machinereport.PQPart{Ports: []int{443}}); strings.Contains(got, popupStart) || got != (machinereport.PQPart{Ports: []int{443}}).UsedBy() {
		t.Errorf("no programs: %q", got)
	}
	// Few programs with many ports: only the ports are behind a button.
	got := cell(page, machinereport.PQPart{Programs: names(2), Ports: numbers(machinereport.MaxPorts + 1)})
	if want := "pa, pb; listening on " + popupStart + "9 ports" + popupSplit + "2" + popupSplit + "4" + popupSplit; !strings.HasPrefix(got, want) {
		t.Errorf("many ports: %q", got)
	}
	// Eight ports are written out.
	if got := cell(page, machinereport.PQPart{Programs: names(2), Ports: numbers(machinereport.MaxPorts)}); strings.Contains(got, popupStart) {
		t.Errorf("eight ports have a button: %q", got)
	}
	// Ports in a row are one item, and the button still counts the ports.
	row := []int{61000, 61001, 61002, 22}
	if got := cell(page, machinereport.PQPart{Programs: names(2), Ports: row}); got != "pa, pb; listening on 22, 61000 to 61002" {
		t.Errorf("ports in a row: %q", got)
	}
	if got := cell(page, machinereport.PQPart{Programs: names(2), Ports: append(numbers(machinereport.MaxPorts), row...)}); !strings.Contains(got, popupStart+"12 ports"+popupSplit) {
		t.Errorf("many ports, some in a row: %q", got)
	}
	// Many of both share a button; text cuts both short.
	both := machinereport.PQPart{Programs: names(6), Ports: numbers(9)}
	if got := cell(page, both); !strings.HasPrefix(got, popupStart+"6 programs, 9 ports"+popupSplit+popupHead+"Programs:") {
		t.Errorf("many of both: %q", got)
	}
	if got := cell(text, both); got != both.UsedBy() {
		t.Errorf("text: %q", got)
	}
	// With each program's own ports, many ports make a button of few programs.
	own := func(ports int) machinereport.PQPart {
		return machinereport.PQPart{Programs: names(2), ProgramPorts: []machinereport.ProgramPorts{{Program: "pa", Ports: numbers(ports), UDPPorts: []int{53, 53}}}}
	}
	if got := cell(page, own(2)); got != "pa (2, 4, UDP 53), pb" {
		t.Errorf("got %q", got)
	}
	if got := cell(page, own(8)); !strings.HasPrefix(got, popupStart+"2 programs"+popupSplit+"pa (2, 4, 6") {
		t.Errorf("got %q", got)
	}
}

func TestSortedLists(t *testing.T) {
	if got := uniqueSorted([]string{"b", "a", "b"}); strings.Join(got, "") != "ab" {
		t.Errorf("got %v", got)
	}
}

func TestInUseNotes(t *testing.T) {
	note := func(running machinereport.RunningPrograms) string {
		return drawn(document{}, func(d *document) { writeInUseNote(d, &machinereport.Report{Running: &running}) })
	}
	wantInOrder(t, note(machinereport.RunningPrograms{Complete: true, Seen: 1}), "covers all 1 process that")
	got := note(machinereport.RunningPrograms{Seen: 3, Hidden: 2, Protected: 4, DebugPrivilegeOff: true})
	wantInOrder(t, got, "covers only 3 of the 9 processes", "refused Hordwise the other 6", "Scan again with `--debug-privilege`")
	wantNone(t, got, "Scan as root", "in containers")
	got = note(machinereport.RunningPrograms{Seen: 3, Hidden: 2, Containers: 1})
	wantInOrder(t, got, "covers only 3 of the 5 processes", "look into the other 2", "Scan as root or administrator", "* 1 process in containers or sandboxes was not looked into.")
}

func TestCopiesOfAFile(t *testing.T) {
	page, text := &document{html: true}, &document{}
	group := machinereport.PartGroup{PQPart: machinereport.PQPart{Path: "/a", In: "image x"}}
	for _, d := range []*document{page, text} {
		if got := placeText(d, group); got != "[image x] /a" {
			t.Errorf("a file on its own: %q", got)
		}
	}
	group.Others = []string{"/b"}
	button := "/a " + popupStart + "1 more copy" + popupSplit + "/b" + popupEnd
	if got := placeText(page, group); got != "[image x] "+button {
		t.Errorf("one copy: %q", got)
	}
	if got := placeText(text, group); got != "[image x] /a (and 1 more copy)" {
		t.Errorf("one copy in text: %q", got)
	}
	group.OtherPaths, group.In = []string{"/n"}, ""
	if got := placeText(page, group); got != "/a "+popupStart+"2 other paths"+popupSplit+"/b"+popupSplit+"/n"+popupEnd {
		t.Errorf("one name: %q", got)
	}
	group.OtherPaths, group.Others = []string{"/n", "/m"}, []string{"/b", "/c"}
	if got := placeText(page, group); !strings.Contains(got, "4 other paths") {
		t.Errorf("two of each: %q", got)
	}
}

func TestWhatWasSearched(t *testing.T) {
	d := &machinereport.DiskSearch{Started: []string{"/", "/srv"}, Folders: 10, Files: 20, Seconds: 1.5, FoldersNotRead: 3, NotReadExamples: []string{"/x", "/y"},
		Skipped: []string{"/a", "/c1 (a cache" + cacheSuffix}}
	got := drawn(document{}, func(doc *document) { writeDiskSearch(doc, d) })
	wantInOrder(t, got, "  Searched:      /, /srv (10 folders, 20 files, in 1.5 seconds)\n", "  Left out:      /a; /c1 (a cache, searched only with `--include-caches`)\n",
		"  Not readable:  3 folders, 0 archives (the JSON report names the first 2 folders)\n")
	d.Skipped, d.NotReadExamples = append(d.Skipped, "/c2 (a cache"+cacheSuffix), nil
	got = drawn(document{}, func(doc *document) { writeDiskSearch(doc, d) })
	wantInOrder(t, got, "/a; 2 caches, searched only with `--include-caches`\n", "3 folders, 0 archives\n")
	if got := drawn(document{}, func(doc *document) { writeDiskSearch(doc, nil) }); got != "" {
		t.Errorf("a report with no search says %q", got)
	}
}

func TestMachineFacts(t *testing.T) {
	machine := machinereport.Machine{HostName: "web01", MachineID: "abc", MachineIDSource: results.IDFromMAC, Addresses: []string{"10.0.0.5", "172.17.0.1"}, InternalAddresses: []string{"172.17.0.1"}}
	wantInOrder(t, hostText(t, &machinereport.Report{Machine: machine}), "Machine ID:     abc (made from a network card's hardware address)\n", "10.0.0.5, 172.17.0.1 (inside this machine)\n")
	machine.MachineIDSource = ""
	wantInOrder(t, hostText(t, &machinereport.Report{Machine: machine}), "Machine ID:     abc\n")
	machine.MachineID, machine.MachineIDSource = "", results.IDFromMAC
	wantNone(t, hostText(t, &machinereport.Report{Machine: machine}), "Machine ID", "(made from ")
}

// Findings that no section shows, and libraries not counted, at the end.
func TestOtherFindings(t *testing.T) {
	report := &machinereport.Report{Verdicts: &judgement.Report{NonCompliant: judgement.PlainFindings("Oddity: a", "Shown: b", "Shown: b2 (why)", "Shown: b: more"), NotJudged: []string{"Oddity: c"}, NotCovered: []string{"Oddity: d"}}}
	got := drawn(document{subjects: list.All()}, func(d *document) { writeOtherFindings(d, report, []string{"Shown: b", "Shown: b2"}) })
	wantInOrder(t, got, "OTHER NON-COMPLIANT FINDINGS\n", "  * Oddity: a\n", "COULD NOT BE JUDGED\n", "  * Oddity: c\n", "NOT COVERED BY POLICY\n", "  * Oddity: d\n")
	wantNone(t, got, "Shown:")

	// A finding a subject shows itself is left out, whichever kind it is.
	shown := 0
	set := list.All()
	check := func(s any) {
		if shows, ok := s.(subject.Showing); ok {
			for _, start := range shows.Shown().Starts {
				shown++
				if !shownInItsSection(set, start+" x") {
					t.Errorf("%q is not found to be shown", start)
				}
			}
			for _, part := range shows.Shown().Contains {
				shown++
				if !shownInItsSection(set, "x"+part+"x") {
					t.Errorf("%q is not found to be shown", part)
				}
			}
		}
	}
	for _, s := range set.Hosts {
		check(s)
	}
	for _, f := range set.Finders {
		check(f)
	}
	if shown == 0 || shownInItsSection(set, "Oddity: a") {
		t.Error("no subject shows a finding, or all of them are shown")
	}
}

func TestOtherLibrariesBestFirst(t *testing.T) {
	row := func(name, level, path string) []string { return []string{name, "", "", path, markVerdict(level, "v")} }
	others := [][]string{row("bad", levelBad, "/b"), row("good", levelGood, "/g"+notFromPackageMark), row("fair", levelFair, "/f")}
	got := drawn(document{}, func(d *document) { writeOtherLibraries(d, others) })
	wantInOrder(t, got, "OTHER CRYPTOGRAPHY LIBRARIES", "\n  good", "\n  fair", "\n  bad", notFromPackageLine)
	if got := drawn(document{html: true}, func(d *document) { notFromPackageNote(d) }); got != "" {
		t.Errorf("a web page has the note: %q", got)
	}
}

// A row says why a library has its verdict, or why it has none, and says that a library
// has no post-quantum algorithms only if it was assessed.
func TestOtherLibraryRow(t *testing.T) {
	refused := judgement.Verdict{Classification: "non-compliant", Reasons: []judgement.Reason{{Text: policy.NoPostQuantumReason}}}
	for _, test := range []struct {
		algorithms []string
		verdict    judgement.Verdict
		want       string
	}{
		{nil, refused, "none found|/lib|" + reasonsText("non-compliant", []string{policy.NoPostQuantumReason})},
		{nil, judgement.Verdict{}, "not known|/lib|" + notAssessed("the policy has no rule for this library")},
		{[]string{"ML-KEM", "ML-DSA"}, judgement.Verdict{}, "ML-KEM, ML-DSA|/lib|" + notAssessed("the policy has no rule for this library")},
	} {
		row := otherLibraryRow(subject.OtherLibrary{Name: "lib 1", Purpose: "a purpose", Algorithms: test.algorithms}, test.verdict, "/lib")
		if got := strings.Join(row, "|"); got != "lib 1|a purpose|"+test.want {
			t.Errorf("got %q, want %q", got, "lib 1|a purpose|"+test.want)
		}
	}
}

// The tables of a section have a blank line between them, in plain text only,
// and a report with no readiness answers draws none.
func TestSoftwareTablesApart(t *testing.T) {
	sw := &software{rows: []softwareRow{
		{machinereport.ReadyYes, 0, []string{"lib", "TLS", "ready", "", "", "", "/l"}, "", false},
		{machinereport.ReadyYes, 1, []string{"prog", "TLS", "ready", "", "", "", "/p"}, "", false},
	}}
	draw := func(kind document) string {
		return drawn(kind, func(d *document) { sw.write(d, &machinereport.Report{}, subject.SectionTLS) })
	}
	wantInOrder(t, draw(document{}), "/l\n\n  Programs (1 of 1 ready)\n  -----------------------\n")
	for _, kind := range []document{{html: true}, {markdown: true}} {
		if got := draw(kind); strings.Contains(got, "\n\n\n\n### Programs") || strings.Contains(got, "</table>\n\n") {
			t.Errorf("a blank line meant for plain text:\n%s", got)
		}
	}
	if got := drawn(document{}, func(d *document) {
		(&software{}).write(d, &machinereport.Report{Running: &machinereport.RunningPrograms{}}, subject.SectionTLS)
	}); got != "" {
		t.Errorf("no software writes %q", got)
	}
	if hasRow(&machinereport.Report{}, "/l") {
		t.Error("a report with no readiness answers has a row")
	}
}

func TestPopups(t *testing.T) {
	page := &document{html: true}
	for name, got := range map[string]string{
		"nothing": popupList(page, "l", nil, true, "plain"), "a short list": popupList(page, "l", names(popupMin), false, "plain"),
		"text": popupList(&document{}, "l", names(9), true, "plain"),
	} {
		if got != "plain" {
			t.Errorf("%s has a button: %q", name, got)
		}
	}
	marked := "x " + popupList(page, "a<b", []string{popupHead + "One:", "p<q", popupHead + "Two:", "r"}, true, "") + " y " + popupList(page, "z", []string{"s"}, true, "")
	want := `x <button type="button" class="more" popovertarget="list-1" aria-label="Show: a&lt;b" title="Show: a&lt;b">&#8801; a&lt;b</button>` +
		`<div popover id="list-1" class="popup"><h3>a&lt;b</h3><h4>One:</h4><ul><li>p&lt;q</li></ul><h4>Two:</h4><ul><li>r</li></ul>` +
		`<button type="button" class="close" popovertarget="list-1" popovertargetaction="hide">Close</button></div> y `
	got := numberPopups(htmlText(marked))
	if !strings.HasPrefix(got, want) || !strings.Contains(got, `<div popover id="list-2" class="popup"><h3>z</h3><ul><li>s</li></ul><button`) {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := printable(htmlText("a" + popupStart + "<b>")); got != "a&lt;b&gt;" {
		t.Errorf("a mark with no end: %q", got)
	}
	if got := printable(htmlText("a" + helpStart + "<b>")); got != "a&lt;b&gt;" {
		t.Errorf("a help mark with no end: %q", got)
	}
}

func TestHelpNamesItsMessage(t *testing.T) {
	if got := htmlText("x" + notFromPackageMark); !strings.Contains(got, `aria-label="Explain:  (not from a package)"`) {
		t.Errorf("the button does not name its message: %s", got)
	}
	got := htmlCellIn("Supports ML-KEM", true)
	if !strings.Contains(got, `aria-label="Explain: this message"`) || strings.Contains(got, `<span class="prose">`) {
		t.Errorf("a whole cell explained: %s", got)
	}
}

func TestHTTPSRequestRows(t *testing.T) {
	text := func(server *netreport.Service) string {
		return drawn(document{subjects: list.All()}, func(d *document) { writeReport(d, server) })
	}
	got := text(&netreport.Service{HTTPS: &httpreport.Report{Requested: "https://a/", RedirectNote: "not followed", HTTP3: "h3=:443", Problem: "cut off"}})
	wantNone(t, got, "Answer:")
	wantInOrder(t, got, "HTTPS REQUEST\n", "Requested:       https://a/\n", "Target scanned:  no. Not followed.\n", "HTTP/3:          advertised on UDP port 443\n", "Problem:         cut off\n")
	wantNone(t, got, "Redirects to:")
	got = text(&netreport.Service{HTTPS: &httpreport.Report{Status: "200 OK"}})
	wantInOrder(t, got, "Answer:        200 OK\n", "Redirects to:  none found\n", "HTTP/3:        not advertised\n")
	wantNone(t, got, "scanned:", "Problem:", "Redirect type:")
	wantInOrder(t, text(&netreport.Service{HTTPSNote: "an unusual port"}), "HTTPS REQUEST\n", "Not made:  An unusual port.\n")
	wantNone(t, text(&netreport.Service{}), "HTTPS REQUEST")

	// Only the first of the two reports points to the other.
	server := tlsExample()
	server.QUICScan = tlsExample()
	if n := strings.Count(text(server), "(a separate service: see the QUIC report below)"); n != 1 {
		t.Errorf("the HTTP/3 line is there %d times, want 1", n)
	}
}

// A client that was not read past STARTTLS: what was said, then the problems.
func TestClientConversation(t *testing.T) {
	client := baseClientReport()
	client.StartTLS, client.StartTLSTranscript, client.Problems = "smtp", []string{"client: EHLO x", "server: 250 ok"}, []string{"it hung up"}
	client.Verdicts = nil
	got := written(t, func(out *strings.Builder) error { return WriteClientText(list.All(), out, client) })
	wantInOrder(t, got, "Policy:         (none)\n", "PQ readiness:       Unknown\n", "CONVERSATION BEFORE TLS (SMTP)\n", "  client: EHLO x\n  server: 250 ok\n", "PROBLEMS\n", "  * It hung up.\n")
	client.StartTLSTranscript = nil
	wantNone(t, written(t, func(out *strings.Builder) error { return WriteClientText(list.All(), out, client) }), "CONVERSATION")
}

// The notes on further servers read as a yes or a no.
func TestScannedAnswer(t *testing.T) {
	for note, want := range map[string]string{
		"scanned: see the QUIC report below":         "yes. See the QUIC report below.",
		"not scanned: the scan failed: refused":      "no. The scan failed: refused.",
		"the redirect stays on the same server":      "no. The redirect stays on the same server.",
		"tried to scan it, but could not: no answer": "no. Tried to scan it, but could not: no answer.",
	} {
		if got := scannedAnswer(note); got != want {
			t.Errorf("%q: %q, want %q", note, got, want)
		}
	}
	for advert, want := range map[string]string{
		`h3=":443"; ma=86400`:        "advertised on UDP port 443",
		`h3="quic.example.com:8443"`: "advertised on quic.example.com, UDP port 8443",
		"h3=?":                       "advertised, but the address could not be read: h3=?",
	} {
		if got := http3Text(advert); got != want {
			t.Errorf("%q: %q, want %q", advert, got, want)
		}
	}
}

// An option in a popup's list is drawn as code, as it is in the page's other text.
func TestPopupItemsWithCode(t *testing.T) {
	got := popupHTML("1 folder", []string{"/home/a/.cache (a cache" + cacheSuffix})
	if !strings.Contains(got, "searched only with <code>--include-caches</code>)") || strings.Contains(got, "`") {
		t.Errorf("the option is not drawn as code: %s", got)
	}
}
