package output

// This file writes the text form of a host report: a scan of the machine
// dernspur ran on ("dernspur host"). It uses the same layout helpers
// as the server reports in text.go.

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/results"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// WriteHostText writes one host report as plain text.
func WriteHostText(subjects subject.Set, w io.Writer, report *machinereport.Report) error {
	return writeHost(w, report, &document{subjects: subjects})
}

// WriteHostMarkdown writes one host report as Markdown.
func WriteHostMarkdown(subjects subject.Set, w io.Writer, report *machinereport.Report) error {
	// The host report is long, so it starts with a table of contents.
	return writeHost(w, report, &document{subjects: subjects, markdown: true, contents: true, contentsAt: -1})
}

// WriteHostHTML writes one host report as a web page.
func WriteHostHTML(subjects subject.Set, w io.Writer, report *machinereport.Report) error {
	return writeHost(w, report, &document{subjects: subjects, html: true})
}

// writeHost writes one host report into doc, which says whether it is to
// be plain text, Markdown or a web page.
func writeHost(w io.Writer, report *machinereport.Report, doc *document) error {
	text := *doc
	writeHostReport(&text, report)
	return writeOut(w, &text)
}

// writeHostReport writes one machine's report into a document: on its own
// (writeHost), or as one of several (readiness_full.go).
func writeHostReport(text *document, report *machinereport.Report) {
	m := report.Machine

	// The host report is long: all its sections start closed, and its
	// contents is the way in (another report's first section starts open).
	text.allClosed = true
	defer func() { text.allClosed = false }()

	title(text, "DERNSPUR MACHINE REPORT")
	machineID := m.MachineID
	if source := machineIDSources[m.MachineIDSource]; machineID != "" && source != "" {
		machineID += " (" + source + ")"
	}
	packageManager := report.PackageManager
	if packageManager == "" {
		packageManager = "(none)"
	}
	fips := report.FIPSText()
	if fips == "none" {
		fips += " (" + map[string]string{"freebsd": "FreeBSD", "darwin": "macOS"}[m.OS] + " has no system-wide FIPS mode)"
	}
	rows := [][]string{{"Machine:", m.HostName}}
	if machineID != "" {
		rows = append(rows, []string{"Machine ID:", machineID})
	}
	rows = append(rows,
		[]string{"System:", m.OSName},
		[]string{"Architecture:", m.Architecture},
		[]string{"Addresses:", noneIfEmpty(addressText(m))},
		[]string{"Run as " + machinereport.AdministratorOf(m.OS) + ":", m.Administrator.YesNo()},
		[]string{"FIPS mode:", fips},
		[]string{"Packages from:", packageManager},
	)
	if chip := report.TPM; chip != nil {
		value := strings.TrimPrefix(chip.String(), "TPM ")
		if chip.Note != "" {
			value += " (" + chip.Note + ")"
		}
		rows = append(rows, []string{"TPM:", value})
	}
	// Scanned and Policy end the details table, as in every report.
	rows = append(rows,
		[]string{"Scanned:", fmt.Sprintf("%s, took %.1f seconds", report.ScanStarted.UTC().Format("2006-01-02 15:04:05 MST"), report.ScanDurationSeconds)},
		[]string{policyLabel, policyText(orNotJudged(report.Verdicts).Policy)},
		[]string{notTrustedLabel, notTrustedText(report.Trust)},
	)
	writeHeader(text, rows, []headline{{"Machine:", ""}, {"System:", ""}, {"Scanned:", "scanned "}}, "Machine details")

	// The two summary lines, as in every report; the TLS and SSH readiness
	// answers are in the brackets of the first.
	text.machine = true
	defer func() { text.machine = false }() // a client's report can follow on the same page
	summaryLines(text, summariseHost(text.subjects, report))
	// For a machine only: what the disk search covered, so the reader knows
	// what the rest of the report covers before reading it.
	writeDiskSearch(text, report.DiskSearch)

	// Then each topic, with everything about it: the TLS and SSH software is
	// the first thing in its section.
	found := gatherSoftware(text, report)
	for _, section := range subject.Sections {
		beginTopic(text, section)
		if section == subject.SectionTLS || section == subject.SectionSSH {
			found.write(text, report, section)
		}
		for _, place := range []subject.Place{subject.PlaceEarly, subject.PlaceUsual, subject.PlaceConfigs, subject.PlaceAfterConfigs, subject.PlaceLate, subject.PlaceFinal} {
			drawHosts(text, report, section, place)
		}
		endTopic(text)
	}
	// The last of the details, then what is left over: a web page has them in
	// parts of their own (partOf).
	writeOtherLibraries(text, found.others)
	writeOtherFindings(text, report, found.findings)
	writeList(text, "PROBLEMS", "", scanSentences(report.Problems))
	writeList(text, "NOTES", "", notesWith(scanSentences(readableNotes(report.Notes)), report.Verdicts))
}

// machineIDSources says where a machine ID came from. The ID shown is a short
// hash of what the system gave, hence "made from".
var machineIDSources = map[string]string{
	results.IDFromSystem:   "made from the operating system's machine ID",
	results.IDFromMAC:      "made from a network card's hardware address",
	results.IDFromHostName: "made from the host name",
	results.IDFromOption:   "given with `--machine`",
}

// drawHosts draws what the subjects, and the finders that draw, have for one
// section of the report, among those of one place in it (subject.Placed: the
// order of the lists is not the order of the report, as the subjects are
// collected and judged in an order of their own). A subject that belongs in
// several sections (subject.Split) draws only its part of this one.
func drawHosts(text *document, report *machinereport.Report, section subject.Section, place subject.Place) {
	verdicts := orNotJudged(report.Verdicts)
	for _, s := range text.subjects.Hosts {
		if subject.PlaceOf(s) != place || !slices.Contains(subject.SectionsOf(s), section) || !s.Present(report) {
			continue
		}
		if split, ok := s.(subject.Split); ok {
			split.DrawIn(section, report, verdicts, report.PQReadiness, drawing{text})
			continue
		}
		s.Draw(report, verdicts, report.PQReadiness, drawing{text})
	}
	for _, finder := range text.subjects.Finders { // drawn whether or not anything was found
		if drawn, ok := finder.(subject.Drawn); ok && subject.PlaceOf(finder) == place && slices.Contains(subject.SectionsOf(finder), section) {
			drawn.Draw(report, verdicts, report.PQReadiness, drawing{text})
		}
	}
}

// writeOtherFindings lists the non-compliant findings that no other
// section shows with its verdict. Almost every finding is beside what it
// judges (a row's COMPLIANCE column, a host key, a root, a certificate), and
// listing them again here only repeated them (the user's choice,
// 2026-12-11), so the section is written only when something is left: a
// kind of finding added later, until its section shows it. The full list
// is in the JSON report and the readiness report made by dernspur report.
// NOT COVERED BY POLICY follows in the same way. tabled names the findings the
// software tables show.
func writeOtherFindings(text *document, report *machinereport.Report, tabled []string) {
	left := func(line string) bool {
		return len(withoutTabled([]string{line}, tabled)) > 0 && !shownInItsSection(text.subjects, line)
	}
	other := func(lines []string) []string {
		kept := []string{}
		for _, line := range lines {
			if left(line) {
				kept = append(kept, line)
			}
		}
		return kept
	}
	verdicts := orNotJudged(report.Verdicts)
	findings := slices.DeleteFunc(slices.Clone(verdicts.NonCompliant), func(finding judgement.Finding) bool { return !left(finding.String()) })
	if len(findings) > 0 {
		heading(text, "OTHER NON-COMPLIANT FINDINGS")
		explain(text, "This section lists the non-compliant items that are not shown in the sections above.")
	}
	for _, finding := range findings {
		placesBullet(text, finding)
	}
	writeList(text, "COULD NOT BE JUDGED", "This section lists the items whose verdict depends on something the scan could not find out.", other(verdicts.NotJudged))
	writeList(text, "NOT COVERED BY POLICY", "This section lists the items that the policy has no rule for. They are neither compliant nor non-compliant.", other(verdicts.NotCovered))
}

// shownInItsSection says whether a finding is shown, with its verdict, in
// the section about it. Each subject and finder that shows its findings
// says how they are named (subject.Showing), so a new kind needs nothing
// here.
func shownInItsSection(subjects subject.Set, finding string) bool {
	showing := func(shown subject.Shown) bool {
		for _, start := range shown.Starts {
			if strings.HasPrefix(finding, start) {
				return true
			}
		}
		for _, part := range shown.Contains {
			if strings.Contains(finding, part) {
				return true
			}
		}
		return false
	}
	for _, s := range subjects.Hosts {
		if shows, ok := s.(subject.Showing); ok && showing(shows.Shown()) {
			return true
		}
	}
	for _, finder := range subjects.Finders {
		if shows, ok := finder.(subject.Showing); ok && showing(shows.Shown()) {
			return true
		}
	}
	return false
}

// writeDiskSearch says what the disk search covered. It comes straight
// after the summary lines, before the findings (the user's choice): it
// tells the reader what the rest of the report covers. Reports saved
// without a disk search have none.
func writeDiskSearch(text *document, d *machinereport.DiskSearch) {
	if d == nil {
		return
	}
	heading(text, "WHAT WAS SEARCHED")
	explain(text, "This section shows which of this machine's disks and folders were searched for cryptography, and which were left out.")
	notRead := fmt.Sprintf("%s folders, %s archives", thousands(d.FoldersNotRead), thousands(d.ArchivesNotRead))
	if len(d.NotReadExamples) > 0 {
		notRead += " (the JSON report names the first " + strconv.Itoa(len(d.NotReadExamples)) + " folders)"
	}
	table(text, 2, [][]string{
		{"Searched:", fmt.Sprintf("%s (%s folders, %s files, in %.1f seconds)", strings.Join(d.Started, ", "), thousands(d.Folders), thousands(d.Files), d.Seconds)},
		{"Left out:", noneIfEmpty(popupList(text, wording.Count(len(d.Skipped), "folder"), d.Skipped, false, skippedText(d.Skipped)))},
		{"Not readable:", notRead},
	})
}

// thousands writes a count with a comma between each three digits: "133,850".
func thousands(n int) string {
	digits := strconv.Itoa(n)
	for at := len(digits) - 3; at > 0 && digits[at-1] != '-'; at -= 3 {
		digits = digits[:at] + "," + digits[at:]
	}
	return digits
}

// moreCopies is "1 more copy" or "3 more copies".
func moreCopies(n int) string { return plural(n, "more copy", "more copies") }

// plural is "1 name" or "3 names", with the plural given.
func plural(n int, one, several string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + several
}

// placeText is a part's path, with its container or image and any copies.
// A web page has a button after the path that opens the copies' paths.
func placeText(text *document, part machinereport.PartGroup) string {
	more := part.Copies()
	if text.html && more != "" {
		more = " " + popupList(text, part.ElsewhereLabel(), part.Elsewhere(), true, "")
	}
	return inFolder(part.In, part.Place()+more)
}

// inFolder is a path after the container or image it is in, if any.
func inFolder(in, path string) string {
	if in == "" {
		return path
	}
	return "[" + in + "] " + path
}

// addressText lists the machine's addresses, marking those on networks
// inside the machine.
func addressText(m machinereport.Machine) string {
	list := []string{}
	for _, address := range m.Addresses {
		if slices.Contains(m.InternalAddresses, address) {
			address += " (inside this machine)"
		}
		list = append(list, address)
	}
	return strings.Join(list, ", ")
}

// cacheSuffix ends the reason of every folder the disk search left out as a
// cache (see disksearch.cacheReason).
const cacheSuffix = ", searched only with `--include-caches`)"

// skippedText lists the folders left out of the disk search. Caches can be
// dozens on a Windows machine (one temporary folder per user), so they are
// counted, not named: the JSON report names each one.
func skippedText(skipped []string) string {
	others, caches := []string{}, []string{}
	for _, folder := range skipped {
		if strings.HasSuffix(folder, cacheSuffix) {
			caches = append(caches, folder)
		} else {
			others = append(others, folder)
		}
	}
	if len(caches) == 1 {
		others = append(others, caches...) // one is worth naming
	} else if len(caches) > 1 {
		others = append(others, fmt.Sprintf("%d caches, searched only with `--include-caches`", len(caches)))
	}
	return strings.Join(others, "; ")
}
