package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The stored text reports are evenly spaced (internal/render/output/spacing.go):
// a table has a blank line above it, only a section's heading has two, and no
// line ends in spaces. TestFullReports keeps these files up to date.
func TestStoredReportsAreSpaced(t *testing.T) {
	names, err := filepath.Glob("testdata/reports/*.txt")
	if err != nil || len(names) == 0 {
		t.Fatalf("no stored reports: %v", err)
	}
	columns := regexp.MustCompile(`^ *-+(  +-+)+$`) // the lines under the names of several columns
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
		at := func(i int) string {
			if i < 0 || i >= len(lines) {
				return ""
			}
			return lines[i]
		}
		drawn := func(line string) bool { return strings.HasPrefix(line, "====") || strings.HasPrefix(line, "####") }
		for i, line := range lines {
			if line != strings.TrimRight(line, " ") {
				t.Errorf("%s:%d ends in spaces", name, i+1)
			}
			if i > 1 && columns.MatchString(line) && at(i-2) != "" {
				t.Errorf("%s:%d: a table with no blank line above it, after %q", name, i+1, at(i-2))
			}
			if i > 1 && line != "" && at(i-1) == "" && at(i-2) == "" && !drawn(line) && !drawn(at(i+1)) {
				t.Errorf("%s:%d: two blank lines above %q", name, i+1, line)
			}
		}
	}
}
