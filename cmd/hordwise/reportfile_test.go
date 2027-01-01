package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
)

// write sends one report through a reportWriter and gives what reached
// standard output.
func write(t *testing.T, format, name, report string) string {
	t.Helper()
	return printedBy(t, func() {
		w := newReportWriter(format, name)
		if _, err := io.WriteString(w, report); err != nil {
			t.Error(err)
		}
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	})
}

// atScreen makes the reports think that standard output is the screen (or is
// not) for the rest of the test.
func atScreen(t *testing.T, screen bool) {
	old := onScreen
	onScreen = func() bool { return screen }
	t.Cleanup(func() { onScreen = old })
}

func TestReportToFile(t *testing.T) {
	t.Chdir(t.TempDir())
	atScreen(t, true)

	for _, report := range []string{"first", "second"} {
		if printed := write(t, formatHTML, "example.com 443", report); printed != "" {
			t.Errorf("printed %q as well", printed)
		}
	}
	write(t, formatMarkdown, "web01", "third")
	// Nothing is written over.
	for file, want := range map[string]string{"example.com-443.html": "first", "example.com-443-2.html": "second", "web01.md": "third"} {
		if got, err := os.ReadFile(file); err != nil || string(got) != want {
			t.Errorf("%s: %q, %v", file, got, err)
		}
	}

	// Other formats are read on the screen, a text report with a blank line
	// between it and the command.
	for format, want := range map[string]string{formatText: "\nreport", formatJSON: "report", formatCSV: "report", formatCBOM: "report"} {
		if printed := write(t, format, "web01", "report"); printed != want {
			t.Errorf("%s: printed %q", format, printed)
		}
	}

	// A redirected report goes where it was sent.
	atScreen(t, false)
	if printed := write(t, formatHTML, "web02", "page"); printed != "page" {
		t.Errorf("redirected: printed %q", printed)
	}
	if printed := write(t, formatText, "web02", "report"); printed != "report" {
		t.Errorf("redirected text: printed %q", printed)
	}
	if _, err := os.Stat("web02.html"); !os.IsNotExist(err) {
		t.Error("redirected: a file was made as well")
	}
}

// A report that writes nothing leaves no file.
func TestEmptyReport(t *testing.T) {
	t.Chdir(t.TempDir())
	atScreen(t, true)
	if err := newReportWriter(formatHTML, "nothing").Close(); err != nil {
		t.Fatal(err)
	}
	if files, _ := os.ReadDir("."); len(files) != 0 {
		t.Errorf("made %v", files)
	}
}

func TestFileName(t *testing.T) {
	for name, want := range map[string]string{
		"web01":              "web01",
		"client 2001:db8::1": "client-2001-db8-1",
		"../../etc/passwd":   "etc-passwd",
		`C:\Windows\x`:       "C-Windows-x",
		"-rf":                "rf",
		".hidden":            "hidden",
		"\x1b[31m":           "31m",
		"":                   "report",
		"...":                "report",
	} {
		if got := fileName(name); got != want {
			t.Errorf("fileName(%q) = %q, not %q", name, got, want)
		}
	}
	if got := fileName(strings.Repeat("a", 500)); len(got) != 100 {
		t.Errorf("a long name gives %d characters", len(got))
	}
}

func TestHints(t *testing.T) {
	old := os.Args
	defer func() { os.Args = old }()
	os.Args = []string{"./hordwise-linux-amd64"}
	var out strings.Builder
	destination{path: "my results.jsonl"}.afterScan(&out, 1, "web01", "", false)
	wantAll(t, "hint", out.String(),
		`  ./hordwise-linux-amd64 report "my results.jsonl" --name web01`+"\n",
		`  ./hordwise-linux-amd64 report "my results.jsonl" --name web01 --format html`)

	// The default file need not be named, and a list is compared.
	out.Reset()
	destination{path: defaultSaveFile}.afterScan(&out, 3, "", "london", false)
	wantAll(t, "hint for a list", out.String(), "To compare them as text:\n  ./hordwise-linux-amd64 report --site london\n",
		"  ./hordwise-linux-amd64 report --site london --format html")
	// With nothing saved there is only the scan to run again, and no need
	// if the full report has been printed.
	out.Reset()
	destination{}.afterScan(&out, 1, "web01", "", true)
	if out.Len() != 0 {
		t.Errorf("after a full report that was not saved: %q", out.String())
	}
	// With no result there is nothing to read, only where the failures are.
	for _, c := range []struct {
		to     destination
		failed int
		want   string
	}{{destination{path: "x.jsonl"}, 1, "\nThe failure was saved to x.jsonl.\n"}, {destination{path: "x.jsonl"}, 3, "\nThe 3 failures were saved to x.jsonl.\n"},
		{destination{}, 1, ""}, {destination{stdout: true}, 1, ""}} {
		out.Reset()
		if c.to.afterFailures(&out, c.failed); out.String() != c.want {
			t.Errorf("%d failed: %q, want %q", c.failed, out.String(), c.want)
		}
	}
	// Characters that mean something to a shell are quoted.
	for word, want := range map[string]string{
		"web01": "web01", "10.0.0.1:443": "10.0.0.1:443", "~/x": "~/x",
		"R&D": `"R&D"`, "[::1]:443": `"[::1]:443"`, "a b": `"a b"`, "": `""`, "it's": `"it's"`,
		"a$b": `'a$b'`, `say "x"`: `'say "x"'`, "`id`": "'`id`'",
	} {
		for _, windows := range []bool{false, true} {
			if got := quotedFor(word, windows); got != want {
				t.Errorf("quotedFor(%q, %v) = %s, want %s", word, windows, got, want)
			}
		}
	}
	for word, want := range map[string][2]string{ // on Unix, on Windows
		`C:\x\a.jsonl`:    {`'C:\x\a.jsonl'`, `C:\x\a.jsonl`},
		"it's $(id)":      {`'it'\''s $(id)'`, `'it''s $(id)'`},
		"a!b":             {"'a!b'", `"a!b"`},
		"a\u201d$x\u2019": {"'a\u201d$x\u2019'", "'a\u201d$x\u2019\u2019'"},
		"a\u2019b":        {"\"a\u2019b\"", "\"a\u2019b\""},
	} {
		if unix, windows := quotedFor(word, false), quotedFor(word, true); unix != want[0] || windows != want[1] {
			t.Errorf("quotedFor(%q) = %s and %s, want %s", word, unix, windows, want)
		}
	}
	for system, want := range map[string]string{"linux": "as root.", "freebsd": "as root.", "darwin": "as root.", "windows": "as administrator."} {
		if got := machinereport.NotAdministrator(system); !strings.HasSuffix(got, want) || strings.Contains(got, "sudo") {
			t.Errorf("advice on %s: %q", system, got)
		}
	}
}

// TestSummaryHasNoWarning: the warning to share with care belongs to the
// reports. The lines after a scan say only where the results are.
func TestSummaryHasNoWarning(t *testing.T) {
	for _, full := range []bool{false, true} {
		var out strings.Builder
		destination{path: defaultSaveFile}.afterScan(&out, 3, "", "", full)
		if strings.Contains(out.String(), "with care") || !strings.HasPrefix(out.String(), "\nSaved to ") {
			t.Errorf("full %v: got\n%s", full, out.String())
		}
	}
}

// TestSpaceAboveTheSummary: on the screen, a blank line comes between the
// command and the summary of one scan. A list has a line for each instead.
func TestSpaceAboveTheSummary(t *testing.T) {
	madeUpScans(t)
	t.Chdir(t.TempDir())
	list := listOf(t, "web.example 443", "plain.example 443")
	for _, screen := range []bool{true, false} {
		atScreen(t, screen)
		if o := runAll(t, "web.example", "443", "--no-save"); strings.HasPrefix(o.out, "\nweb.example port 443") != screen || strings.HasPrefix(o.out, "\n\n") {
			t.Errorf("screen %v: %.80q", screen, o.out)
		}
		if o := runAll(t, "web.example", "443", "--no-save", "--full"); strings.HasPrefix(o.out, "\nShare") != screen {
			t.Errorf("screen %v, in full: %.80q", screen, o.out)
		}
		if o := runAll(t, "scan", "--targets", list, "--no-save"); strings.HasPrefix(o.out, "\n") {
			t.Errorf("screen %v, a list: %.80q", screen, o.out)
		}
	}
	// With the results on standard output, the summary is on the other one.
	old := watched
	defer func() { watched = old }()
	for _, person := range []bool{true, false} {
		watched = func() bool { return person }
		if o := runAll(t, "web.example", "443", "--save", "-"); strings.HasPrefix(o.message, "\nweb.example") != person || strings.HasPrefix(o.out, "\n") {
			t.Errorf("a person watching %v: %.80q and %.40q", person, o.message, o.out)
		}
	}
}
