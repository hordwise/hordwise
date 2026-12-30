package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/results"
	"github.com/dernspur/dernspur/internal/judge/policy"
)

// TestFrontPageExcerpt keeps the sample report on the front page true. It
// prints the text report of a saved scan and looks for the excerpt in it, so
// a change to the report's format or to the built-in policy cannot leave the
// page behind.
//
// In the excerpt a line holding only "..." stands for lines left out. The
// lines between two such marks must follow one another in the report.
//
// When this fails, change the excerpt in README.md to match the report.
// TestExampleReports looks after docs/examples.
func TestFrontPageExcerpt(t *testing.T) {
	report := frontPageReport(t)

	at := 0 // the report's first line not yet matched
	for _, block := range frontPageBlocks(t) {
		found := -1
		for i := at; i+len(block) <= len(report); i++ {
			if slices.Equal(report[i:i+len(block)], block) {
				found = i
				break
			}
		}
		if found < 0 {
			t.Fatalf("the report no longer has these lines of the excerpt in README.md, in this order:\n%s",
				strings.Join(block, "\n"))
		}
		at = found + len(block)
	}
}

// frontPageReport gives the lines of the saved scan's text report.
func frontPageReport(t *testing.T) []string {
	t.Helper()
	records, warnings, err := results.Read("testdata/front-page-scan.jsonl")
	if err != nil || len(warnings) > 0 {
		t.Fatalf("reading the saved scan: %v %v", err, warnings)
	}
	servers, clients, hosts, _ := results.Latest(records)
	var out bytes.Buffer
	err = printNamedResults(&out, servers, clients, hosts, "127.0.0.1", formatText, false, policy.Default(subjects))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(out.String(), "\n")
}

// frontPageBlocks gives the excerpt in README.md, cut at its "..." lines.
func frontPageBlocks(t *testing.T) [][]string {
	t.Helper()
	page, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	// Git may check the file out with Windows line endings.
	text := strings.ReplaceAll(string(page), "\r\n", "\n")
	_, text, found := strings.Cut(text, "\n## Example\n")
	if found {
		_, text, found = strings.Cut(text, "\n```text\n")
	}
	if found {
		text, _, found = strings.Cut(text, "\n```\n")
	}
	if !found {
		t.Fatal(`README.md has no text block under "## Example"`)
	}

	blocks := [][]string{{}}
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "..." {
			blocks = append(blocks, []string{})
			continue
		}
		blocks[len(blocks)-1] = append(blocks[len(blocks)-1], line)
	}
	return blocks
}

// TestExampleReports keeps docs/examples as Dernspur writes them today: a sentence that is
// reworded, or a section that moves, must change there too. To write them again, run
// "go test ./cmd/dernspur -run TestExampleReports -update".
func TestExampleReports(t *testing.T) {
	for format, path := range map[string]string{"markdown": "../../docs/examples/server-report.md", "html": "../../docs/examples/server-report.html"} {
		got := runDernspur(t, "report", "testdata/front-page-scan.jsonl", "--name", "127.0.0.1", "--format", format, "--warning", "fixed")
		if *update {
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// (A checkout on Windows may have changed the line ends.)
		if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
			t.Errorf("%s is out of date: run this test with -update", path)
		}
	}
}
