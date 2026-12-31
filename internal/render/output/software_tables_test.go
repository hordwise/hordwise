package output

import (
	"html"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/goreport"
	"github.com/hordwise/hordwise/internal/data/report/javareport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/signingreport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/goprog"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// TestSoftwareTablesByKind checks that the TLS section and the SSH section have
// a table for each kind of software, each headed with how many of its rows are ready,
// and each with its best rows first.
func TestSoftwareTablesByKind(t *testing.T) {
	part := func(protocol, kind, what, answer string) machinereport.PQPart {
		return machinereport.PQPart{Protocol: protocol, Kind: kind, What: what, PostQuantum: answer, Why: "because", Path: "/p/" + what}
	}
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
		PQReadiness: &machinereport.PQReadiness{Parts: []machinereport.PQPart{
			part(machinereport.AnswerSSH, machinereport.KindProgram, "OpenSSH server 9.9", machinereport.ReadyYes),
			part(machinereport.AnswerSSH, "", "libssh 0.12.2", machinereport.ReadyYes),
			part(machinereport.AnswerTLS, machinereport.KindSetting, "nginx setting ssl_protocols", machinereport.ReadyNo),
			part(machinereport.AnswerTLS, "", "OpenSSL 3.0.7", machinereport.ReadyNo),
			part(machinereport.AnswerTLS, machinereport.KindProgram, "Go program web", machinereport.ReadyYes),
			part(machinereport.AnswerTLS, machinereport.KindRuntime, "Java 21.0.1", machinereport.ReadyNo),
			part(machinereport.AnswerTLS, "", "OpenSSL 3.5.9", machinereport.ReadyYes),
		}},
		DiskSearch: &machinereport.DiskSearch{}, Problems: []string{}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	order := []string{headed("TLS"), "Libraries (1 of 2 ready)", "OpenSSL 3.5.9", "OpenSSL 3.0.7",
		"Programs (1 of 1 ready)", "Go program web",
		"Runtimes (0 of 1 ready)", "are in Platforms.", "Java 21.0.1",
		"Settings (1 holding back post-quantum key establishment)", "nginx setting ssl_protocols",
		headed("SSH"), "Libraries (1 of 1 ready)", "libssh 0.12.2", "Programs (1 of 1 ready)", "OpenSSH server 9.9"}
	last := -1
	for _, want := range order {
		at := strings.Index(text[last+1:], want)
		if at < 0 {
			t.Fatalf("missing %q (in this order) in:\n%s", want, text)
		}
		last += 1 + at
	}
	if strings.Contains(text, "Services (") || strings.Contains(text, "Other software (") {
		t.Errorf("a table with no rows is written:\n%s", text)
	}
}

// TestReasonsStartWithACapital checks the capital letter of a reason, and
// that a name written in lower case keeps it.
func TestReasonsStartWithACapital(t *testing.T) {
	for reason, want := range map[string]string{
		"supports ML-KEM":                                "Supports ML-KEM",
		"has ML-KEM, but not by default":                 "Has ML-KEM, but not by default",
		"libssh allows mlkem768x25519-sha256":            "libssh allows mlkem768x25519-sha256",
		"ssl_ecdh_curve is not set":                      "ssl_ecdh_curve is not set",
		"jdk.tls.namedGroups needs a value":              "jdk.tls.namedGroups needs a value",
		"ssh's default key establishment methods apply":  "ssh's default key establishment methods apply",
		"sshd's default key establishment methods apply": "sshd's default key establishment methods apply",
		"line 12 (ssl_ecdh_curve x)":                     "Line 12 (ssl_ecdh_curve x)",
		"strongSwan has ML-KEM only from 6.0":            "strongSwan has ML-KEM only from 6.0",
		"":                                               "",
		"élan":                                           "Élan",
	} {
		if got := capitalReason(reason); got != want {
			t.Errorf("capitalReason(%q) = %q, want %q", reason, got, want)
		}
	}
}

// TestHelpAtTheEndOfACell checks the explanations of a whole cell: one "?"
// at its end, the cell's words unchanged, and only the most particular
// explanation when several would apply.
func TestHelpAtTheEndOfACell(t *testing.T) {
	cell := htmlCell("Supports ML-KEM, and the crypto policy allows it")
	if !strings.HasPrefix(cell, "Supports ML-KEM, and the crypto policy allows it<button") {
		t.Errorf("the cell's words changed, or the button is not at the end: %s", cell)
	}
	if strings.Count(cell, `class="help"`) != 1 || !strings.Contains(cell, "update-crypto-policies") {
		t.Errorf("want one button, with the crypto policy's explanation: %s", cell)
	}
	for said, want := range map[string]string{
		"FIPS mode: its FIPS provider 3.0.7 has no ML-KEM (added in 3.5)": "FIPS provider module",
		"supports ML-KEM": "post-quantum key establishment method ML-KEM",
		"Supports ML-KEM, if its settings ask for it":                                                           "The Connections part shows",
		"supports ML-KEM, but tries classical first":                                                            "ML-KEM is used only if the server does not accept the classical one",
		"Offers X25519MLKEM768 by default":                                                                      "carries its own TLS",
		"supports ML-KEM, and it does not follow the crypto policy":                                             "the library does not read it",
		"No running program uses it, but installed software links to it: curl, wget":                            "built to load it",
		"No running program uses it, and no installed software was found that links to it":                      "found no installed program",
		"No running program uses it, but installed software may link to it, as the disk was not fully searched": "Search the whole disk",
		"No running program was seen using it":                                                                  "not run as root or administrator",
		"not seen running":                                                                                      "could look into only some",
	} {
		got := htmlCell(said)
		if strings.Count(got, `class="help"`) != 1 || !strings.Contains(got, want) || !strings.HasPrefix(got, markNames(said, html.EscapeString)) {
			t.Errorf("%q: want one button at the end explaining %q, got %s", said, want, got)
		}
	}
}

// TestGoFIPSReasonsAreExplained checks that a Go program that has no ML-KEM in
// FIPS mode has the "?" that says whose version of Go built it. The reason
// comes from the subject itself, so that the two cannot drift apart.
func TestGoFIPSReasonsAreExplained(t *testing.T) {
	for _, test := range []struct {
		program goreport.Program
		want    string
	}{
		{goreport.Program{GoVersion: "go1.26.3 (Red Hat 1.26.3-4.el10)", OpenSSL: true}, "Red Hat has its own version of Go"},
		{goreport.Program{GoVersion: "go1.25.14", OpenSSL: true, Microsoft: true}, "Microsoft has its own version of Go"},
	} {
		test.program.Path, test.program.UsesTLS = "/usr/bin/tool", true
		report := &machinereport.Report{FIPSMode: scalar.Yes, GoPrograms: []goreport.Program{test.program}}
		goprog.Finder{}.AnswerEntries(report)
		why := goprog.Finder{}.Stacks(report)[0].Why
		if cell := htmlCell(capitalise(why)); !strings.Contains(cell, test.want) {
			t.Errorf("%q is not explained: %s", why, cell)
		}
	}
}

// TestNotFromPackageHasAHelpButton checks that a web page explains "(not from
// a package)" beside each mark, with no note under the table, while the other
// formats keep the note.
func TestNotFromPackageHasAHelpButton(t *testing.T) {
	cell := htmlCell("/opt/app/lib.so" + notFromPackageMark)
	if !strings.Contains(cell, "lib.so</span> (not from a package)<button") || !strings.Contains(cell, "Whoever installed it") {
		t.Errorf("no help beside the mark: %s", cell)
	}
	// The explanation is in the button's tooltip and in its popup, and nowhere else.
	if got := strings.Count(cell, "Whoever installed it"); got != 2 {
		t.Errorf("the explanation is written %d times, want 2 (tooltip and popup): %s", got, cell)
	}
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
		PQReadiness: &machinereport.PQReadiness{Parts: []machinereport.PQPart{
			{Protocol: machinereport.AnswerTLS, What: "OpenSSL 3.5.9", Path: "/opt/app/libcrypto.so.3", PostQuantum: machinereport.ReadyYes, Why: "x"}}},
		Libraries:  []softwarereport.Library{{Name: "OpenSSL", UpstreamVersion: "3.5.9", Path: "/opt/app/libcrypto.so.3"}},
		DiskSearch: &machinereport.DiskSearch{}, Problems: []string{}}
	var page strings.Builder
	if err := WriteHostHTML(list.All(), &page, report); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page.String(), "is shown after a path") {
		t.Error("the web page has the note under the table as well as the button")
	}
}

// TestCodeSpans checks that our own messages can name a command, a setting
// or a file in backticks: <code> in a web page, a code span in Markdown, and
// nothing a scan could use to make more than monospace text.
func TestCodeSpans(t *testing.T) {
	cell := htmlCell("run `update-crypto-policies --check` or `ssl_ecdh_curve`, not ` `, a lone ` or <b>")
	for _, want := range []string{"<code>update-crypto-policies --check</code>", "<code>ssl_ecdh_curve</code>", "&lt;b&gt;"} {
		if !strings.Contains(cell, want) {
			t.Errorf("the cell lacks %q: %s", want, cell)
		}
	}
	if strings.Count(cell, "<code>") != 2 {
		t.Errorf("want two code spans, as an empty pair and a lone backtick are not spans: %s", cell)
	}
	// Whatever is inside a span is escaped, so it cannot be markup.
	if got := htmlText("`<script>alert(1)</script>`"); strings.Contains(got, "<script>") || !strings.Contains(got, "<code>&lt;script&gt;") {
		t.Errorf("markup in a span: %s", got)
	}
	// Markdown has a code span for tame text, and escapes the rest as ever.
	if got := markdownVerdicts("set `ssl_ecdh_curve` and `a|b` and [x](y)"); got != "set `ssl_ecdh_curve` and \\`a\\|b\\` and \\[x\\](y)" {
		t.Errorf("Markdown value: %s", got)
	}
	var md document
	md.markdown = true
	explain(&md, "Run `update-crypto-policies` or <b>.")
	if got := md.String(); !strings.Contains(got, "Run `update-crypto-policies` or \\<b\\>.") {
		t.Errorf("Markdown sentence: %q", got)
	}
}

// TestReplacedLibraryListedOnce checks that a library updated on disk but
// still running is listed in the "updated on disk" table only when it has no
// row of its own in the software tables, and in old results with no
// readiness answers.
func TestReplacedLibraryListedOnce(t *testing.T) {
	running := &machinereport.RunningPrograms{Complete: true, Seen: 3, Replaced: []machinereport.ReplacedLibrary{
		{Path: "/usr/lib64/libcrypto.so.3.5.9", Programs: []string{"sshd"}},
		{Path: "/usr/lib64/libodd.so.1", Programs: []string{"odd"}}}}
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
		Running: running, DiskSearch: &machinereport.DiskSearch{}, Problems: []string{}}
	render := func() string {
		var out strings.Builder
		if err := WriteHostText(list.All(), &out, report); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}

	// An unrelated row, so that the software tables are drawn.
	other := machinereport.PQPart{Protocol: machinereport.AnswerTLS, What: "OpenSSL 3.0.7", PostQuantum: machinereport.ReadyNo, Why: "because", Path: "/p/openssl"}
	report.PQReadiness = &machinereport.PQReadiness{Parts: []machinereport.PQPart{other}}
	text := render()
	for _, want := range []string{"updated on disk", "libcrypto.so.3.5.9", "libodd.so.1"} {
		if !strings.Contains(text, want) {
			t.Errorf("with no row for either, %q is missing:\n%s", want, text)
		}
	}

	// With a row for libcrypto, only the library with no row is listed.
	report.PQReadiness.Parts = append(report.PQReadiness.Parts, machinereport.PQPart{Protocol: machinereport.AnswerTLS, What: "OpenSSL 3.5.9 (old copy, still running)",
		PostQuantum: machinereport.ReadyYes, Why: "because", Path: "/usr/lib64/libcrypto.so.3.5.9"})
	text = render()
	if !strings.Contains(text, "libodd.so.1") || !strings.Contains(text, "updated on disk") {
		t.Errorf("the library with no row is missing:\n%s", text)
	}
	if strings.Count(text, "libcrypto.so.3.5.9") != 1 { // its row's PATH column only
		t.Errorf("libcrypto should appear once, in its own row:\n%s", text)
	}
}

// TestSettingsTableListsEverySetting checks that the Settings table holds
// every setting read from a service's configuration: those that hold
// post-quantum back with their reason and the policy's finding, and the rest
// as "no effect seen", after them and out of the count. It has no IN USE BY
// or COMPLIANCE column, and there is no section of its own.
func TestSettingsTableListsEverySetting(t *testing.T) {
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
		ServiceSettings: []servicereport.Setting{
			{Service: "Dovecot", Name: "ssl_cipher_list", Value: "PROFILE=SYSTEM", File: "/etc/dovecot/10-ssl.conf", Line: 3},
			{Service: "nginx", Name: "ssl_protocols", Value: "TLSv1.2", File: "/etc/nginx/nginx.conf", Line: 19}},
		Verdicts: &judgement.Report{NonCompliant: judgement.PlainFindings(
			"setting of nginx `ssl_protocols` at /etc/nginx/nginx.conf line 19: Protocol version TLS 1.2 (TLS-1.2: no post-quantum key establishment)")},
		DiskSearch: &machinereport.DiskSearch{}, Problems: []string{}}
	report.PQReadiness = &machinereport.PQReadiness{Parts: []machinereport.PQPart{{Protocol: machinereport.AnswerTLS, Kind: machinereport.KindSetting,
		What: "nginx setting `ssl_protocols`", PostQuantum: machinereport.ReadyNo,
		Why: "line 19 (`ssl_protocols TLSv1.2`) switches TLS 1.3 off. To reduce this risk: allow TLSv1.3", Path: "/etc/nginx/nginx.conf", Item: "/etc/nginx/nginx.conf line 19 ssl_protocols"}}}

	var page strings.Builder
	if err := WriteHostHTML(list.All(), &page, report); err != nil {
		t.Fatal(err)
	}
	text := page.String()
	start := strings.Index(text, "Settings (1 holding back post-quantum key establishment, 1 with no effect seen)")
	if start < 0 {
		t.Fatalf("no Settings table with that heading:\n%s", text)
	}
	table := text[start : start+strings.Index(text[start:], "</table>")]
	for _, want := range []string{"nginx setting", "Dovecot setting", "no effect seen", "The policy does not accept TLS 1.2 ("} {
		if !strings.Contains(table, want) {
			t.Errorf("the Settings table lacks %q:\n%s", want, table)
		}
	}
	for _, unwanted := range []string{"IN USE BY", "COMPLIANCE"} {
		if strings.Contains(table, unwanted) {
			t.Errorf("the Settings table has a %s column", unwanted)
		}
	}
	if strings.Index(table, "nginx setting") > strings.Index(table, "Dovecot setting") {
		t.Error("the row that holds post-quantum back should come before the harmless one")
	}
	if strings.Contains(text, "SERVICE TLS SETTINGS") {
		t.Error("the section of its own is still there")
	}
	// The advice stays last in the reason.
	if strings.Index(table, "The policy does not accept") > strings.Index(table, "To reduce this risk:") {
		t.Error("the policy's finding should come before the advice")
	}
}

// TestInUseNoteComesFirst checks that the note on the IN USE BY column is
// written once, straight after the SOFTWARE heading and before the tables
// that have the column.
func TestInUseNoteComesFirst(t *testing.T) {
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
		Running: &machinereport.RunningPrograms{Complete: true, Seen: 40},
		PQReadiness: &machinereport.PQReadiness{Parts: []machinereport.PQPart{
			{Protocol: machinereport.AnswerTLS, What: "OpenSSL 3.5.9", PostQuantum: machinereport.ReadyYes, Why: "because", Path: "/lib/libssl.so.3"},
			{Protocol: machinereport.AnswerSSH, What: "OpenSSH server 9.9", PostQuantum: machinereport.ReadyYes, Why: "because", Path: "/usr/sbin/sshd"}}},
		DiskSearch: &machinereport.DiskSearch{}, Problems: []string{}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	const note = "* The IN USE BY column covers all 40 processes"
	if strings.Count(text, note) != 1 {
		t.Fatalf("the note should be written once, not %d times:\n%s", strings.Count(text, note), text)
	}
	heading, at := strings.Index(text, "SOFTWARE\n"), strings.Index(text, note)
	if !(heading >= 0 && heading < at && at < strings.Index(text, "Libraries (")) {
		t.Errorf("the note should come after the SOFTWARE heading and before the first table:\n%s", text)
	}
}

// TestNotesComeBeforeTheirTables checks that what explains a table, or says
// what it leaves out, is written above it: the reader reads the note first.
func TestNotesComeBeforeTheirTables(t *testing.T) {
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
		CertificateFiles:     []certreport.CertificateFile{{Path: "/etc/ssl/a.pem", Owner: "machine"}},
		FilesLeftOut:         []certreport.FilesLeftOut{{Files: 3, Reason: "they were expired"}},
		SigningKeys:          []signingreport.Key{{Manager: "apt", Algorithm: "RSA", Bits: 4096, Name: "Example"}},
		UnsignedRepositories: []string{"http://repo.example/"},
		DiskSearch:           &machinereport.DiskSearch{}, Problems: []string{}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, c := range []struct{ note, table string }{
		{"Files left out", "SUBJECT"},
	} {
		note, table := strings.Index(text, c.note), strings.Index(text, c.table)
		if note < 0 || table < 0 || note > table {
			t.Errorf("%q should come before the table with %q (at %d and %d):\n%s", c.note, c.table, note, table, text)
		}
	}
}

// TestToFixStartsALine checks that a reason's advice is drawn on a line of its
// own: a paragraph with a gap on the web page, a new line under the reason's
// words in plain text, and still inline in Markdown, whose table cells have
// no line breaks.
func TestToFixStartsALine(t *testing.T) {
	atRealWidth(t)
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
		PQReadiness: &machinereport.PQReadiness{Parts: []machinereport.PQPart{{Protocol: machinereport.AnswerTLS, Kind: machinereport.KindSetting,
			What: "nginx setting `ssl_protocols`", PostQuantum: machinereport.ReadyNo,
			Why: "line 19 (`ssl_protocols TLSv1.2`) switches TLS 1.3 off. To reduce this risk: allow TLSv1.3, or remove the line (an older " +
				"OpenSSL does not know the name, and the server may not start, so check the library's version first)", Path: "/etc/nginx/nginx.conf"}}},
		DiskSearch: &machinereport.DiskSearch{}, Problems: []string{}}

	var page strings.Builder
	if err := WriteHostHTML(list.All(), &page, report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page.String(), `switches TLS 1.3 off.<span class="fix">To reduce this risk: allow`) {
		t.Errorf("the web page should put the advice in its own block:\n%s", page.String())
	}

	var plain strings.Builder
	if err := WriteHostText(list.All(), &plain, report); err != nil {
		t.Fatal(err)
	}
	var reasonAt, fixAt = -1, -1
	for n, line := range strings.Split(plain.String(), "\n") {
		if strings.Contains(line, "Reason:") {
			reasonAt = n
		}
		if strings.HasPrefix(strings.TrimSpace(line), "To reduce this risk: allow") {
			fixAt = n
			if !strings.HasPrefix(line, "               ") {
				t.Errorf("the advice should be indented under the reason's words: %q", line)
			}
		}
	}
	if reasonAt < 0 || fixAt <= reasonAt {
		t.Errorf("the advice should start a line after the reason (lines %d and %d):\n%s", reasonAt, fixAt, plain.String())
	}

	var markdown strings.Builder
	if err := WriteHostMarkdown(list.All(), &markdown, report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(markdown.String(), "off. To reduce this risk: allow") {
		t.Errorf("Markdown keeps the advice inline:\n%s", markdown.String())
	}
}

// TestInUseByStartsWithACapital checks that Hordwise's own phrases in the
// IN USE BY column start with a capital, and a list of programs does not.
func TestInUseByStartsWithACapital(t *testing.T) {
	report := &machinereport.Report{Running: &machinereport.RunningPrograms{Complete: true, Seen: 5}, DiskSearch: &machinereport.DiskSearch{WholeDisk: true, LinkFiles: 3}}
	for _, c := range []struct {
		part machinereport.PQPart
		want string
	}{
		{machinereport.PQPart{Use: machinereport.UseNotSeen, Path: "/usr/bin/prog", What: "Go program prog"}, "Not running"},
		{machinereport.PQPart{Use: machinereport.UseNotSeen, Path: "/usr/lib/libssl.so.3", What: "OpenSSL 3.0.7"}, "No running program uses it, and no installed software was found that links to it"},
		{machinereport.PQPart{Use: machinereport.UseRunning, Programs: []string{"nginx", "sshd"}, Path: "/usr/lib/libssl.so.3", What: "OpenSSL 3.0.7"}, "nginx, sshd"},
	} {
		if got := usedByText(&document{}, report, c.part); got != c.want {
			t.Errorf("IN USE BY = %q, want %q", got, c.want)
		}
	}
}

// TestContainerImagesSentence checks that the note on the IN USE BY column
// says that libraries in container images count, only when the report has
// some, and that the report has no table of images of its own.
func TestContainerImagesSentence(t *testing.T) {
	parts := []machinereport.PQPart{{Protocol: machinereport.AnswerTLS, What: "OpenSSL 3.5.9", PostQuantum: machinereport.ReadyYes, Why: "because", Path: "/lib/libssl.so.3"}}
	report := func(folders []machinereport.ContainerFolder, running *machinereport.RunningPrograms) string {
		r := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"}, Running: running,
			ContainerFolders: folders, PQReadiness: &machinereport.PQReadiness{Parts: parts,
				Images: []machinereport.ImageReadiness{{Name: "Podman image nginx:alpine", Answers: machinereport.NewAnswers(machinereport.AnswerTLS, "yes", machinereport.AnswerSSH, "none")}}},
			DiskSearch: &machinereport.DiskSearch{}, Problems: []string{}}
		var out strings.Builder
		if err := WriteHostText(list.All(), &out, r); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	folders := []machinereport.ContainerFolder{{Folder: "/var/lib/containers/x/diff", Is: "Podman image nginx:alpine"}}
	const sentence = "* Libraries inside container images always count. The PATH column names their image."

	withRunning := report(folders, &machinereport.RunningPrograms{Complete: true, Seen: 5})
	if strings.Count(withRunning, sentence) != 1 || !strings.Contains(withRunning, "could start at any time.\n    "+sentence) {
		t.Errorf("the sentence should end the list, once:\n%s", withRunning)
	}
	if strings.Contains(withRunning, "own answer") || strings.Contains(withRunning, "IMAGE") {
		t.Errorf("there should be no table of images:\n%s", withRunning)
	}
	withoutRunning := report(folders, nil)
	if !strings.Contains(withoutRunning, sentence) || strings.Contains(withoutRunning, "IN USE BY column covers") {
		t.Errorf("the sentence should be alone when programs were not read:\n%s", withoutRunning)
	}
	if none := report(nil, &machinereport.RunningPrograms{Complete: true, Seen: 5}); strings.Contains(none, "container images") {
		t.Errorf("a machine with no images should not mention them:\n%s", none)
	}
}

// TestSoftwareSentenceSaysWhereIdentityIs: the software answer is about key
// exchange, so each section says where what proves a server's identity is.
func TestSoftwareSentenceSaysWhereIdentityIs(t *testing.T) {
	tls := softwareSentence(subject.SectionTLS)
	ssh := softwareSentence(subject.SectionSSH)
	for _, want := range []string{"post-quantum key establishment", "CERTIFICATES AND KEYS"} {
		if !strings.Contains(tls, want) {
			t.Errorf("TLS sentence lacks %q: %s", want, tls)
		}
	}
	for _, want := range []string{"post-quantum key establishment", "Host keys", "SERVER SETTINGS"} {
		if !strings.Contains(ssh, want) {
			t.Errorf("SSH sentence lacks %q: %s", want, ssh)
		}
	}
}

// TestJavaProgramsShareTheirJavasAnswer: a running Java program has a row in
// the Programs table with the answer of the Java it runs on, and is not
// counted again; the Java's own row stays in the Runtimes table.
func TestJavaProgramsShareTheirJavasAnswer(t *testing.T) {
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
		Java: []javareport.Installation{{Path: "/usr/lib/jvm/jre-21", Version: "21.0.13.1"}},
		Running: &machinereport.RunningPrograms{Complete: true, JavaPrograms: []javareport.Program{
			{Name: "Apache Kafka", NameFrom: "jar manifest", Path: "/opt/kafka/libs/kafka_2.13-3.9.0.jar", Installation: "/usr/lib/jvm/jre-21", Ports: []int{9092}, Processes: 1},
			{Name: "payroll-service", NameFrom: "jar file name", Path: "/srv/payroll-service-2.4.1.jar", Installation: "/opt/gone", Processes: 2}}},
		PQReadiness: &machinereport.PQReadiness{Parts: []machinereport.PQPart{
			{Protocol: machinereport.AnswerTLS, Kind: machinereport.KindProgram, What: "Go program web", PostQuantum: machinereport.ReadyYes, Path: "/p/web"},
			{Protocol: machinereport.AnswerTLS, Kind: machinereport.KindRuntime, What: "Java 21.0.13.1", PostQuantum: machinereport.ReadyNo, Path: "/usr/lib/jvm/jre-21"}}},
		DiskSearch: &machinereport.DiskSearch{}, Problems: []string{}}
	var out strings.Builder
	if err := WriteHostText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Programs (1 of 1 ready, 2 more, answered by the Java they run on)",
		"Java program Apache Kafka (on Java 21.0.13.1)", "Running, listening on 9092",
		"Java program payroll-service", "not known",
		"Runtimes (0 of 1 ready)"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Programs (1 of 3 ready") {
		t.Error("a Java program was counted in the table's answer")
	}
}

// A setting that allows post-quantum key exchange only says so, between the rows that hold
// it back and those with no effect.
func TestSettingsTablePQOnly(t *testing.T) {
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "db01", OS: "linux"}, DiskSearch: &machinereport.DiskSearch{}, Problems: []string{},
		ServiceSettings: []servicereport.Setting{
			{Service: "MySQL", Version: "26.7.0", Name: "tls_version", Value: "TLSv1.3", File: "/etc/my.cnf", Line: 2},
			{Service: "MySQL", Version: "26.7.0", Name: "force_pqc", Value: "ON", File: "/etc/my.cnf", Line: 3}}}
	text := hostText(t, report)
	if !strings.Contains(text, "1 with no effect seen, 1 allowing post-quantum key establishment only") {
		t.Errorf("the heading does not count it:\n%s", text)
	}
	forced, other := strings.Index(text, "force_pqc"), strings.Index(text, "tls_version")
	if !strings.Contains(text, "PQ only") || forced < 0 || forced > other {
		t.Errorf("no row that says PQ only, or not in its place:\n%s", text)
	}
}
