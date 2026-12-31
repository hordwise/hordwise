package main

// A safety net for the direction of dependencies.
//
// Hordwise has three parts, over the data that they share (internal/data and internal/util):
//
//   - the scanner (internal/scan), which reads machines and talks to services;
//   - the reports (internal/subject, internal/judge and internal/render), which judge and draw
//     what is in a results file;
//   - the command line (this package), which has both.
//
// The first two do not import each other: a change to one cannot break the other, a program
// that only reads saved results needs no scanner, and one that only scans needs no policy and
// no reports. That is easy to undo by accident with one import.

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const internal = "github.com/hordwise/hordwise/internal/"

// systems are those that Hordwise is built for. Some files are only for one of them, so each
// is asked about.
var systems = []string{"linux", "windows", "darwin", "freebsd"}

// parts are the folders under internal/ of each part of the program.
var parts = map[string][]string{
	"the scanner": {"scan"},
	"the reports": {"subject", "judge", "render"},
	"shared":      {"data", "util"},
}

// partOf gives the part of the program that a package is in, "" for one that is not
// Hordwise's.
func partOf(path string) string {
	folder, ours := strings.CutPrefix(path, internal)
	if !ours {
		return ""
	}
	folder, _, _ = strings.Cut(folder, "/")
	for part, folders := range parts {
		if slices.Contains(folders, folder) {
			return part
		}
	}
	return "no part"
}

// TestPartsAreSeparate: the scanner and the reports use only themselves and what is shared,
// and what is shared uses neither.
func TestPartsAreSeparate(t *testing.T) {
	for _, system := range systems {
		t.Setenv("GOOS", system)
		seen := map[string]int{}
		for path, imports := range importsOf(t, internal+"...") {
			if path == internal+"licences" || path == internal+"doccheck" { // the licences' text, and a check of the documents
				continue
			}
			part := partOf(path)
			if part == "no part" {
				t.Errorf("%s is in no part of the program: add its folder to parts", path)
			}
			seen[part]++
			for _, imported := range imports {
				if other := partOf(imported); other != "" && other != part && other != "shared" {
					t.Errorf("%s: %s (%s) imports %s (%s)", system, path, part, imported, other)
				}
			}
		}
		if seen["the scanner"] < 30 || seen["the reports"] < 30 || seen["shared"] < 20 {
			t.Errorf("%s: found only %v packages: is this test looking in the right folder?", system, seen)
		}
	}
}

// TestJudgingIsHandedItsSubjects: the code that judges and draws may use the interfaces and
// the shared layout, but not the subjects themselves: it is handed those (subject.Set).
func TestJudgingIsHandedItsSubjects(t *testing.T) {
	for _, folder := range []string{"subject", "subject/layout", "judge/...", "render/..."} {
		for path, imports := range importsOf(t, internal+folder) {
			for _, imported := range imports {
				if name, is := strings.CutPrefix(imported, internal+"subject/"); is && name != "layout" {
					t.Errorf("%s imports subject %s: hand it what it needs instead (see subject.Set)", path, name)
				}
			}
		}
	}
}

// TestReadersDoNotDependOnCollectors: a collector uses readers, never the other way round, so
// that two collectors can share a reader and a change to one check cannot break it. (hostscan
// is not a reader: it runs the collectors.)
func TestReadersDoNotDependOnCollectors(t *testing.T) {
	const collectors = internal + "scan/host/collectors"
	for path, imports := range importsOf(t, internal+"scan/...") {
		if path == internal+"scan/host/hostscan" || strings.HasPrefix(path, collectors) {
			continue
		}
		for _, imported := range imports {
			if strings.HasPrefix(imported, collectors) {
				t.Errorf("%s imports %s: move what it needs into a package of its own", path, imported)
			}
		}
	}
}

// TestNoReportConnects: package connect, which every connection is opened with (see
// TestScannersConnectThroughConnect), is shared, but no report is to open one.
func TestNoReportConnects(t *testing.T) {
	for path, imports := range importsOf(t, internal+"...") {
		if partOf(path) == "the reports" && slices.Contains(imports, internal+"util/connect") {
			t.Errorf("%s uses package connect", path)
		}
	}
}

// importsOf gives what each package of a pattern imports itself, without its
// tests' imports.
func importsOf(t *testing.T, pattern string) map[string][]string {
	t.Helper()
	out, err := exec.Command("go", "list", "-f", `{{.ImportPath}} {{join .Imports " "}}`, pattern).Output()
	if err != nil {
		t.Fatalf("go list %s: %v", pattern, err)
	}
	found := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		found[fields[0]] = fields[1:]
	}
	return found
}
