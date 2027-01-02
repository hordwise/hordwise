package output

// This file writes the TLS AND SSH SOFTWARE section of a host report: one
// table of every library and program that makes TLS or SSH connections,
// whether it can use post-quantum key exchange, and whether it was in use.
// The other libraries found are a section of their own near the end
// (writeOtherLibraries). It replaces what used to be six sections (the readiness rows,
// what was in use, the libraries, Go programs, .NET programs and libraries
// inside Java archives), which listed the same things several times.
//
// The rows come from two places:
//
//   - the TLS and SSH stacks the readiness answers are made from
//     (machinereport.PQReadiness.Parts), with their answer and why;
//   - the libraries that are not counted in those answers (building
//     blocks such as Libgcrypt, copies used for something other than TLS,
//     libraries inside Java archives), with what they can do.
//
// The ones that can use post-quantum key exchange come first, then those
// not known, then those that cannot, as every report lists the best first.
// The full detail of each is in the JSON report.
//
// The COMPLIANCE column holds what the findings would otherwise say about each
// row (policyColumn), so the OTHER NON-COMPLIANT FINDINGS section leaves
// those items out (withoutTabled), as it does everything another section
// shows with its verdict (shownInItsSection).

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/judge/readiness"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// answerOrder sorts the rows best first, as every report lists the best
// first (the user's choice, 2026-12-11).
var answerOrder = map[string]int{machinereport.ReadyYes: 0, machinereport.ReadyPartly: 1, machinereport.ReadyUnknown: 2, machinereport.ReadyNo: 3, noEffect: 5, sharesAnswer: 5, judgement.PQOnly: 4}

// noEffect is the answer of a row that is not a part of the answer: a setting
// read and found to hold nothing back (subject.ExtraRow). One that allows post-quantum key
// exchange only says "PQ only" instead. They sort last, so
// the rows that do something come first.
const noEffect = "no effect seen"

// sharesAnswer is the answer of a row that has another row's answer (a Java
// program has that of the Java it runs on): shown, but not counted again. It
// sorts with noEffect, after the rows that have an answer of their own.
const sharesAnswer = "shares another row's answer"

// policyOrder sorts a COMPLIANCE cell best first: compliant, compliant but
// not preferred, non-compliant, not covered, then not assessed. It goes by the
// level of the verdict the cell starts with, as the first two read alike.
func policyOrder(cell string) int {
	for i, level := range []string{levelGood, levelFair, levelBad, levelUnknown} {
		if strings.HasPrefix(cell, verdictStart+level+verdictSplit) {
			return i
		}
	}
	return 4
}

// softwareRow is one row of the software tables.
type softwareRow struct {
	answer string
	group  int // which table: an index into stackGroups
	cells  []string
	key    string // subject.RowKey

	// explained says that a finding further down has the reasons for its verdict.
	explained bool
}

// software is the TLS and SSH software found, gathered once and written in
// two places: the TLS section and the SSH section.
type software struct {
	rows []softwareRow
	// others are the libraries not counted in the answers (the columns
	// of otherColumns), which writeOtherLibraries writes as a section of their own
	// near the end.
	others [][]string
	// findings are the names of the findings the rows show (subject.TableRows).
	findings []string
	// wroteInUse is set once the note on the IN USE BY column is written,
	// at the top of the first section that has software. wroteNotes is set
	// once the libraries updated on disk (writeReplaced) and the container
	// images are written, which is after that section's tables.
	wroteInUse, wroteNotes bool
}

// gatherSoftware collects the rows of the software tables, best first.
func gatherSoftware(text *document, report *machinereport.Report) *software {

	// Files no package owns: installed by hand or by other software, so
	// not updated with the system. Said in the PATH column, with one line
	// under the table explaining it (once a note each).
	notFromPackage := map[string]bool{}
	// Each thing's verdict, found by its path, for the COMPLIANCE column.
	verdicts := map[string]string{}
	rowVerdicts := map[string]string{} // the same by subject.RowKey
	explained := map[string]string{}   // the finding that has the reasons, by subject.RowKey
	added := []subject.TableRows{}     // what the Go programs, the OpenSSH server and client ... have to add
	findings := []string{}
	v := report.Verdicts
	for _, tabled := range tabledSubjects(text.subjects) {
		more := tabled.Rows(report, orNotJudged(v), drawing{text})
		added = append(added, more)
		maps.Copy(verdicts, more.Compliance)
		maps.Copy(rowVerdicts, more.RowCompliance)
		maps.Copy(explained, more.Explained)
		findings = append(findings, more.Findings...)
		for _, path := range more.NotFromPackage {
			notFromPackage[path] = true
		}
	}
	pathText := func(path string) string {
		if notFromPackage[path] {
			return path + notFromPackageMark
		}
		return path
	}

	classification := func(path, key string) string {
		if verdict := cmp.Or(rowVerdicts[key], verdicts[path]); verdict != "" {
			return verdict
		}
		return notAssessed("")
	}

	rows := []softwareRow{}
	others := [][]string{} // the libraries not counted: the columns of otherColumns

	// The stacks counted in the TLS and SSH answers. The machine's own
	// certificates and the disks have their own sections.
	counted := map[string]bool{}
	if r := report.PQReadiness; r != nil {
		shown := []machinereport.PQPart{}
		for _, part := range r.Parts {
			counted[part.Path] = true
			if part.Protocol == machinereport.AnswerTLS || part.Protocol == machinereport.AnswerSSH {
				shown = append(shown, part)
			}
		}
		for _, part := range machinereport.GroupParts(shown) {
			key := subject.RowKey(part.Title(), part.Path, part.Item)
			rows = append(rows, softwareRow{part.PostQuantum, stackGroupOf(part.PQPart), []string{part.Title(), machinereport.AnswerLabel(part.Protocol), answerText(part.PostQuantum), capitalReason(part.Why),
				classification(part.Path, key), usedByText(text, report, part.PQPart), placeText(text, part) + markIf(notFromPackage[part.Path])}, key, false})
		}
	}

	// Rows that are not parts of the answer: settings read that hold nothing
	// back, and programs that have their runtime's answer. They are in their
	// kind's table, after the rows that do something.
	for _, more := range added {
		for _, row := range more.Extra {
			group := stackGroupOf(machinereport.PQPart{Protocol: machinereport.AnswerTLS, Kind: row.Kind})
			key := subject.RowKey(row.Name, row.Path, row.Item)
			answer, shown, verdict := noEffect, noEffect, classification(row.Path, key)
			if row.Only {
				answer, shown = judgement.PQOnly, judgement.PQOnly
			}
			if row.Ready != "" {
				// The runtime's row has the verdict, and says it once.
				answer, shown, verdict = sharesAnswer, answerText(row.Ready), ""
			}
			rows = append(rows, softwareRow{answer, group, []string{row.Name, "TLS", shown, capitalReason(row.Reason),
				verdict, row.Use, pathText(machinereport.AtLine(row.Path, row.Line))}, key, false})
		}
		for _, other := range more.Others {
			if counted[other.Where] {
				continue // it has a row already
			}
			others = append(others, otherLibraryRow(other, v.Of(other.Part, other.Item),
				placeText(text, machinereport.PartGroup{PQPart: machinereport.PQPart{Path: other.Where, In: readiness.WhereUsed(report, other.Where), OtherPaths: other.OtherPaths}})+markIf(notFromPackage[other.Where])))
		}
	}

	for i, row := range rows {
		if finding := explained[row.key]; finding != "" {
			rows[i].explained = true
			rows[i].cells[4] += seeFinding(text, finding)
		}
	}

	// What the policy finds in a row is said in its reason.
	for _, more := range added {
		for i := range rows {
			if reason := more.Reasons[rows[i].key]; reason != "" {
				rows[i].cells[3] = addBeforeFix(rows[i].cells[3], reason)
			}
		}
	}

	// One table for each kind of software, each best first: by the answer,
	// then by the policy's verdict. A reader looks for one thing at a time
	// ("is SSH ready?"), and libraries, programs and settings answer for
	// different reasons.
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].group != rows[j].group {
			return rows[i].group < rows[j].group
		}
		a, b := answerOrder[rows[i].answer], answerOrder[rows[j].answer]
		if a != b {
			return a < b
		}
		return policyOrder(rows[i].cells[4]) < policyOrder(rows[j].cells[4])
	})
	return &software{rows: rows, others: others, findings: findings}
}

// write writes the tables of one section: the TLS tables, or the SSH one.
// It writes nothing, not even a heading, if the section has no software.
func (sw *software) write(text *document, report *machinereport.Report, section subject.Section) {
	names := []string{"NAME", "FOR", "POST-QUANTUM", "REASON", verdictColumn, "IN USE BY", "PATH"}
	// In plain text the details are given where something is to be
	// done. A ready item is one line.
	ready := plainVerdicts(answerText(machinereport.ReadyYes)) // as a plain cell reads
	// A row is in the SSH section if it is about SSH, and in the TLS section
	// otherwise. Both sections have the same tables, by kind.
	mine := func(r softwareRow) bool { return (r.cells[1] == "SSH") == (section == subject.SectionSSH) }
	written, any := 0, false
	for group, title := range stackGroups {
		table, readyCount, answered, shared, only := [][]string{}, 0, 0, 0, 0
		columns := names
		for _, r := range sw.rows {
			if r.group == group && mine(r) {
				table = append(table, r.cells)
				switch r.answer {
				case sharesAnswer:
					shared++
				case judgement.PQOnly:
					only++
				case noEffect:
				default:
					answered++
				}
				if r.answer == machinereport.ReadyYes {
					readyCount++
				}
			}
		}
		if len(table) == 0 {
			continue
		}
		if group == settingGroup {
			// A setting is not in use or classified by the policy, so its
			// table leaves out those two columns.
			columns, table = withoutColumns(names, 4, 5), withoutColumnsIn(table, 4, 5)
		} else if report.Running == nil && !slices.ContainsFunc(table, func(cells []string) bool { return cells[5] != "" }) {
			// The running programs could not be read, as the PROBLEMS section
			// says: an empty column would look as if nothing were in use.
			columns, table = withoutColumns(names, 5), withoutColumnsIn(table, 5)
		}
		if !any {
			any = true
			heading(text, "SOFTWARE")
			explain(text, softwareSentence(section))
			if !sw.wroteInUse {
				sw.wroteInUse = true
				writeInUseNote(text, report)
			}
			if slices.ContainsFunc(sw.rows, func(r softwareRow) bool {
				return mine(r) && strings.HasSuffix(r.cells[6], notFromPackageMark)
			}) {
				notFromPackageNote(text)
			}
		}
		written++
		subheading(text, tableTitle(group, title, readyCount, answered, len(table)-answered-shared-only, shared, only))
		// What a table is about is said above it, before it is read.
		switch group {
		case runtimeGroup:
			note(text, "Each runtime's own settings, trust store and security providers are in Platforms.")
		case settingGroup:
			note(text, "This table lists the TLS settings found in the configuration of each installed service. If a setting is not listed, the service uses its TLS library's default, unless a row says that it has its own.")
		}
		briefTable(text, 2, columns, table, func(row []string) bool { return row[2] == ready })
		if !text.html && slices.ContainsFunc(sw.rows, func(r softwareRow) bool { return r.explained && r.group == group && mine(r) }) {
			note(text, "The reasons for non-compliance are listed under \u201cNon-compliant findings\u201d.")
		}
	}
	if !any {
		return
	}
	if sw.wroteNotes {
		return
	}
	sw.wroteNotes = true
	writeReplaced(text, report)
}

// softwareSentence says what the software tables of a section show. It also
// says what they leave out: the answer is about key exchange, and what proves
// who a server is (a certificate, a host key) is judged elsewhere.
func softwareSentence(section subject.Section) string {
	const answer = "These tables show whether each item can use post-quantum key establishment, and whether it meets the policy. "
	if section == subject.SectionSSH {
		return answer + "Host keys, which prove the server's identity, are under SERVER SETTINGS."
	}
	return answer + "Certificates, which prove a party's identity, are judged separately in CERTIFICATES AND KEYS."
}

// addBeforeFix adds a sentence to a reason, before the advice if it
// has one, so that the advice stays last.
func addBeforeFix(reason, sentence string) string {
	if before, fix, found := strings.Cut(reason, wording.Advice); found {
		return before + ". " + sentence + " " + adviceLabel + fix
	}
	if reason == "" {
		return sentence
	}
	return strings.TrimSuffix(reason, ".") + ". " + sentence
}

// tableTitle is a table's heading with how many of its rows are ready, out
// of those that have an answer, and how many more are only listed. A setting
// is never ready: it holds post-quantum key exchange back or it does not, so
// the Settings table counts those that do, and those that allow nothing else (only).
func tableTitle(group int, title string, ready, answered, listed, shared, only int) string {
	heading := tableTitleCounts(group, title, ready, answered, listed)
	if only > 0 {
		heading = strings.TrimSuffix(heading, ")") + fmt.Sprintf(", %d allowing post-quantum key establishment only)", only)
	}
	if shared == 0 {
		return heading
	}
	// Programs that have their runtime's answer are listed, not counted.
	if answered == 0 && listed == 0 {
		return fmt.Sprintf("%s (%d, answered by the Java they run on)", title, shared)
	}
	return strings.TrimSuffix(heading, ")") + fmt.Sprintf(", %d more, answered by the Java they run on)", shared)
}

// tableTitleCounts is tableTitle without the rows that share an answer.
func tableTitleCounts(group int, title string, ready, answered, listed int) string {
	switch {
	case group == settingGroup && listed == 0:
		return fmt.Sprintf("%s (%d holding back post-quantum key establishment)", title, answered)
	case group == settingGroup && answered == 0:
		return fmt.Sprintf("%s (%d with no effect seen)", title, listed)
	case group == settingGroup:
		return fmt.Sprintf("%s (%d holding back post-quantum key establishment, %d with no effect seen)", title, answered, listed)
	case listed == 0:
		return fmt.Sprintf("%s (%d of %d ready)", title, ready, answered)
	case answered == 0:
		return fmt.Sprintf("%s (%d with no post-quantum effect seen)", title, listed)
	}
	return fmt.Sprintf("%s (%d of %d ready, %d more with no post-quantum effect seen)", title, ready, answered, listed)
}

// withoutColumns is names without the columns at the given indexes.
func withoutColumns(names []string, drop ...int) []string {
	kept := []string{}
	for i, name := range names {
		if !slices.Contains(drop, i) {
			kept = append(kept, name)
		}
	}
	return kept
}

// withoutColumnsIn is withoutColumns for every row of a table.
func withoutColumnsIn(rows [][]string, drop ...int) [][]string {
	kept := make([][]string, len(rows))
	for i, row := range rows {
		kept[i] = withoutColumns(row, drop...)
	}
	return kept
}

// capitalReason gives a reason a capital first letter, as a sentence has. A
// reason that starts with a name that is written in lower case (libssh) or
// a setting (ssl_ecdh_curve, jdk.tls.namedGroups) is left as it is.
func capitalReason(reason string) string {
	word, _, _ := strings.Cut(reason, " ")
	word = strings.TrimSuffix(word, "'s") // "sshd's default ..."
	if strings.ContainsAny(word, "_./") || word != strings.ToLower(word) || slices.Contains(lowerCaseNames, word) {
		return reason
	}
	return capitalise(reason)
}

// lowerCaseNames are names that start a reason or a problem and are never capitalised.
var lowerCaseNames = []string{"libssh", "nginx", "ssh", "sshd", "httpd", "systemd", "rpm", "dpkg", "tls-crypt"}

// capitalise gives text a capital first letter.
func capitalise(text string) string {
	if text == "" {
		return ""
	}
	first, size := utf8.DecodeRuneInString(text)
	return string(unicode.ToUpper(first)) + text[size:]
}

// stackGroups are the tables of the software, in order: libraries first, then
// the programs that bring their own cryptography, and on to what is set up
// above them. The TLS and SSH sections each draw those that have rows. The
// last holds rows with no protocol or kind (a report saved before the
// readiness answers existed), which the TLS section shows.
var stackGroups = []string{"Libraries", "Programs", "Runtimes", "Services", "Settings", "Other software"}

// The tables in stackGroups that are written differently.
const (
	runtimeGroup = 2
)

// settingGroup is the index of the Settings table in stackGroups.
const settingGroup = 4

// stackGroupOf says which table a part belongs in, by its kind.
func stackGroupOf(part machinereport.PQPart) int {
	switch part.Kind {
	case machinereport.KindProgram:
		return 1
	case machinereport.KindRuntime:
		return runtimeGroup
	case machinereport.KindService:
		return 3
	case machinereport.KindSetting:
		return settingGroup
	}
	return 0
}

// notFromPackageMark follows the path of a file no package owns, and
// notFromPackageLine explains it under the table. The package manager is
// not named: some systems have more than one (dpkg and snap, rpm and
// Flatpak), and only the system's own is asked (the user's wording,
// 2026-12-11).
const (
	notFromPackageMark = " (not from a package)"
	notFromPackageLine = "\"(not from a package)\" after a path means that the system's package manager did not install the file, which means that system updates will not change it."
)

// notFromPackageNote explains the mark under the table. A web page explains it
// beside each mark instead, behind a "?" button (help.go).
func notFromPackageNote(text *document) {
	if !text.html {
		note(text, notFromPackageLine)
	}
}

// markIf gives notFromPackageMark when the file is not from a package.
func markIf(notFromPackage bool) string {
	if notFromPackage {
		return notFromPackageMark
	}
	return ""
}

// otherColumns are the columns of the table of other libraries.
var otherColumns = []string{"NAME", "PURPOSE", "PQ ALGORITHMS", "PATH", verdictColumn}

// otherLibraryRow is a library's row in the table of other libraries. All the
// verdict's reasons are given, as the table has no REASON column. A library that
// the policy has no rule for may well have algorithms that Hordwise does not know
// of (a FIPS provider), and only one that was assessed can be said to have none.
func otherLibraryRow(other subject.OtherLibrary, verdict judgement.Verdict, place string) []string {
	cell, algorithms := notAssessed("the policy has no rule for this library"), "not known"
	if verdict.Classification != "" {
		reasons := []string{}
		for _, reason := range verdict.Reasons {
			reasons = append(reasons, reason.Text)
		}
		cell, algorithms = reasonsText(verdict.Classification, reasons), "none found"
	}
	if other.NoAlgorithms {
		algorithms = "none found"
	}
	if len(other.Algorithms) > 0 {
		algorithms = strings.Join(other.Algorithms, ", ")
	}
	return []string{other.Name, other.Purpose, algorithms, place, cell}
}

// writeOtherLibraries writes the libraries not counted in the answers
// (building blocks, copies not used for TLS, libraries inside Java
// archives) as a section of their own, just before NOTES (the user's
// choice, 2026-12-11): at the end of TLS AND SSH SOFTWARE they read as part
// of the answer. They have no answer, so they are sorted by the policy's
// verdict alone.
func writeOtherLibraries(text *document, others [][]string) {
	if len(others) == 0 {
		return
	}
	heading(text, "OTHER CRYPTOGRAPHY LIBRARIES")
	explain(text, "This section lists the cryptography libraries that do not count towards the PQ readiness answers. They either supply algorithms to other software, or are used only for their cryptography and not for TLS or SSH.")
	sort.SliceStable(others, func(i, j int) bool { return policyOrder(others[i][4]) < policyOrder(others[j][4]) })
	headedTable(text, 2, append([][]string{otherColumns}, others...))
	if slices.ContainsFunc(others, func(cells []string) bool { return strings.HasSuffix(cells[3], notFromPackageMark) }) {
		notFromPackageNote(text)
	}
}

// usedByText is the IN USE BY cell of one part: the programs running it
// (and the ports they listen on), or for a library nothing was running,
// the installed software that links to it. "no installed software was found that links to it"
// is said only when the whole disk was searched for programs. After a scan
// that could not see every program it says "seen", as it may be in use where
// the scan could not look.
func usedByText(text *document, report *machinereport.Report, part machinereport.PQPart) string {
	running, search := report.Running, report.DiskSearch
	// Hordwise's own phrases start with a capital, as a sentence does; a
	// list of programs (below) is not capitalised, as their names are not
	// ours to change.
	switch part.Use {
	case machinereport.UseLinked:
		return capitalise(running.NoUser() + machinereport.LinkedPhrase + linkedByText(text, part))
	case machinereport.UseSetToStart, machinereport.UseSwitchedOff:
		return capitalise(running.IdleServer(part.Use))
	case machinereport.UseNotSeen:
		if !isLibraryPart(part) {
			return capitalise(running.Idle()) // a program, a folder or settings
		}
		if search != nil && search.WholeDisk && search.LinkFiles > 0 {
			return capitalise(running.NoUser() + machinereport.NoLinkedPhrase)
		}
		return capitalise(running.NoUser() + machinereport.PartlySearchedPhrase)
	}
	return runningByText(text, part)
}

// runningByText is the IN USE BY cell of a part that programs were running.
// PQPart.UsedBy is cut short ("nginx, sshd and 21 more; listening on 25,
// 443, 993, ..."); a web page names a long list of programs, and a long list
// of ports, in full, each behind a button. Other formats keep the short form.
func runningByText(text *document, part machinereport.PQPart) string {
	if !text.html || len(part.Programs) == 0 {
		return part.UsedBy()
	}
	names := part.Programs
	if len(part.ProgramPorts) > 0 {
		return programsWithPorts(text, names, part.ProgramPorts)
	}
	items := portItems(part.Ports, part.UDPPorts)
	// A long list of each is one button with both lists in it.
	if len(names) > popupMin && len(items) > machinereport.MaxPorts {
		both := append([]string{popupHead + "Programs:"}, names...)
		both = append(both, popupHead+"Listening on:")
		both = append(both, items...)
		return popupList(text, wording.Count(len(names), "program")+", "+wording.Count(countPorts(part), "port"), both, true, "")
	}
	programs := popupList(text, wording.Count(len(names), "program"), names, false, part.UsedByPrograms())
	if len(items) == 0 {
		return programs
	}
	return programs + "; listening on " + portsText(text, items, countPorts(part), part.ListeningOn())
}

// programsWithPorts is the IN USE BY cell when the scan recorded which
// program listens on which port: "nginx (80, 443), sshd (22)". A short list
// is written out; a long one, or one with many ports, is a button that
// opens it, each program with its ports beside it.
func programsWithPorts(text *document, names []string, listening []machinereport.ProgramPorts) string {
	ports := map[string]string{}
	count := 0
	for _, own := range listening {
		items := portItems(own.Ports, own.UDPPorts)
		count += len(items)
		ports[own.Program] = " (" + strings.Join(items, ", ") + ")"
	}
	items := []string{}
	for _, name := range names {
		items = append(items, name+ports[name])
	}
	plain := strings.Join(items, ", ")
	return popupList(text, wording.Count(len(names), "program"), items, count > machinereport.MaxPorts, plain)
}

// portItems are the ports a program listens on, the TCP ports in order and
// then the UDP ones ("UDP 500"). Ports in a row are one item ("61000 to 61027").
func portItems(tcp, udp []int) []string {
	items := wording.Runs(tcp)
	for _, run := range wording.Runs(udp) {
		items = append(items, "UDP "+run)
	}
	return items
}

// portsText is the ports a program listens on. The saved text gives the
// first eight, then "..."; if there are more a web page has all of them
// behind a button.
func portsText(text *document, items []string, count int, saved string) string {
	if len(items) <= machinereport.MaxPorts {
		return saved
	}
	return popupList(text, wording.Count(count, "port"), items, false, saved)
}

// countPorts is how many ports the programs of a part listen on. Their items can be fewer, as
// ports in a row are one.
func countPorts(part machinereport.PQPart) int {
	count := 0
	for _, ports := range [][]int{part.Ports, part.UDPPorts} {
		ports = slices.Clone(ports)
		slices.Sort(ports)
		count += len(slices.Compact(ports))
	}
	return count
}

// uniqueSorted is the names without repeats, in order.
func uniqueSorted(names []string) []string {
	unique := slices.Clone(names)
	sort.Strings(unique)
	return slices.Compact(unique)
}

// linkedByText names the installed software that needs a library. A web page
// shows a long list as a button that opens every name.
func linkedByText(text *document, part machinereport.PQPart) string {
	return popupList(text, wording.Count(len(part.Programs), "program"), part.Programs, false, part.UsedBy())
}

// isLibraryPart says whether a part is a library file, which programs can
// need, rather than a program, a folder (Java) or settings.
func isLibraryPart(part machinereport.PQPart) bool {
	// Both kinds of slash, as a Windows machine's report can be read on Linux.
	name := strings.ToLower(part.Path[strings.LastIndexAny(part.Path, `/\`)+1:])
	return strings.HasSuffix(name, ".so") || strings.Contains(name, ".so.") || strings.HasSuffix(name, ".dll") || strings.HasSuffix(name, ".dylib")
}

// containerImagesSentence says what the reader wants to know about the
// libraries in the machine's container images: how to tell which they are,
// and that they count.
const containerImagesSentence = "Libraries inside container images always count. The PATH column names their image."

// writeInUseNote lists, before the software tables, how much the IN USE BY
// column of its tables is worth, what counts towards the answer at the top, and
// that libraries in container images count.
func writeInUseNote(text *document, report *machinereport.Report) {
	points := []string{}
	if running := report.Running; running != nil {
		// Seen counts the processes that could be looked into; Hidden those
		// that could not (they need root or administrator rights).
		total := running.Seen + running.Hidden
		// This follows from the sentence before it, which means it belongs in
		// the same list item. What to do about it comes last.
		const allCounts = "Hordwise therefore cannot tell which software is unused. To be safe, all the software listed counts towards the PQ readiness answer."
		switch {
		case running.Complete:
			points = append(points,
				fmt.Sprintf("The IN USE BY column covers all %s that were running during the scan.", wording.Count(total, "process")),
				"Software that nothing uses is listed, but does not count towards the PQ readiness answer. It does count if installed software links to it, as that could start at any time.")
		case running.DebugPrivilegeOff:
			points = append(points,
				fmt.Sprintf("The IN USE BY column covers only %d of the %s that were running during the scan. "+
					"Windows refused Hordwise the other %d, because the debug privilege was not switched on. %s Scan again with `--debug-privilege` to see more.",
					running.Seen, wording.Count(total+running.Protected, "process"), running.Hidden+running.Protected, allCounts))
		default:
			points = append(points,
				fmt.Sprintf("The IN USE BY column covers only %d of the %s that were running during the scan. "+
					"Hordwise could not look into the other %d, because it was not run as root or administrator. %s Scan as root or administrator to see every process.",
					running.Seen, wording.Count(total, "process"), running.Hidden, allCounts))
		}
		if running.Containers > 0 {
			points = append(points, fmt.Sprintf("%s in containers or sandboxes %s not looked into.", wording.Count(running.Containers, "process"), wording.Were(running.Containers)))
		}
	}
	if len(report.ContainerFolders) > 0 {
		points = append(points, containerImagesSentence)
	}
	noteList(text, points)
}

// writeReplaced lists the libraries updated on disk whose old copy is still
// running, except those that already have a row of their own in the
// software tables.
func writeReplaced(text *document, report *machinereport.Report) {
	if report.Running == nil {
		return
	}
	if replaced := replacedWithoutRow(report); len(replaced) > 0 {
		if text.html || text.markdown {
			fmt.Fprintln(text)
		}
		label(text, 2, "These libraries were updated on disk, but programs still run the old copy. Restart those programs to use the new one:")
		rows := [][]string{}
		for _, library := range replaced {
			rows = append(rows, []string{library.Path, popupList(text, wording.Count(len(library.Programs), "program"), library.Programs, false, strings.Join(library.Programs, ", "))})
		}
		namedTable(text, 4, []string{"LIBRARY", "STILL USED BY"}, rows)
	}
}

// replacedWithoutRow returns the libraries updated on disk but still running
// in their old copy, leaving out those with a row of their own ("OpenSSL
// 3.5.9 (old copy, still running)"), which says the same and more. What is left is a
// library no finder names, and every library in a report saved before the
// readiness answers existed.
func replacedWithoutRow(report *machinereport.Report) []machinereport.ReplacedLibrary {
	left := []machinereport.ReplacedLibrary{}
	for _, library := range report.Running.Replaced {
		if !hasRow(report, library.Path) {
			left = append(left, library)
		}
	}
	return left
}

// hasRow says whether the readiness answers hold a part for the file.
func hasRow(report *machinereport.Report, path string) bool {
	if report.PQReadiness == nil {
		return false
	}
	return slices.ContainsFunc(report.PQReadiness.Parts, func(part machinereport.PQPart) bool {
		return part.Path == path
	})
}

// tabledSubjects are the finders and host subjects whose items are rows of
// TLS AND SSH SOFTWARE.
func tabledSubjects(subjects subject.Set) []subject.Tabled {
	found := []subject.Tabled{}
	for _, finder := range subjects.Finders {
		if tabled, ok := finder.(subject.Tabled); ok {
			found = append(found, tabled)
		}
	}
	for _, host := range subjects.Hosts {
		if tabled, ok := host.(subject.Tabled); ok {
			found = append(found, tabled)
		}
	}
	return found
}

// withoutTabled leaves out of a findings list the lines about libraries and
// programs that are rows of the software tables (tabled), whose COMPLIANCE
// column says the same.
func withoutTabled(lines, tabled []string) []string {
	kept := []string{}
	for _, line := range lines {
		inTable := false
		for _, item := range tabled {
			if line == item || strings.HasPrefix(line, item+" (") || strings.HasPrefix(line, item+": ") {
				inTable = true
				break
			}
		}
		if !inTable {
			kept = append(kept, line)
		}
	}
	return kept
}
