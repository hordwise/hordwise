package output

// This file writes the post-quantum readiness report of a whole
// environment (hordwise report results.jsonl) as plain text or Markdown,
// with the same layout helpers as every other report. The report itself is
// built by package estate (estate.Build). The web page with its site filter
// (readiness_html.go) and the CSV (readiness_csv.go) are laid out
// differently, so they have files of their own.
//
// Layout (the user's choice, 2026-12-12): servers, clients and container
// images are one table each, one row per item; each machine has a small
// block of its own, as it has many details. Everything is worst first, as
// estate.Build sorts it. The answers are those of each result's own summary:
// key exchange; authentication; and overall.

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/judge/estate"
	"github.com/hordwise/hordwise/internal/subject"
)

// WriteReadinessText writes the readiness report as plain text.
func WriteReadinessText(subjects subject.Set, w io.Writer, report *estate.Report) error {
	text := document{subjects: subjects}
	writeReadiness(&text, report, "")
	return writeOut(w, &text)
}

// WriteReadinessMarkdown writes the readiness report as Markdown.
func WriteReadinessMarkdown(subjects subject.Set, w io.Writer, report *estate.Report) error {
	text := document{subjects: subjects, markdown: true}
	writeReadiness(&text, report, "")
	return writeOut(w, &text)
}

// writeReadiness writes every section of the readiness report as text or
// Markdown. On the web page of "report --full" the sections are drawn by
// the page of the readiness report itself (readiness_html.go), so that both
// have the same boxes, filters and sorting: overview is that overview, as
// the page writes it, and is empty for the other formats.
func writeReadiness(text *document, report *estate.Report, overview string) {
	title(text, "HORDWISE POST-QUANTUM READINESS REPORT")
	made := report.Made.UTC().Format("2006-01-02 15:04:05 UTC")
	if overview != "" { // a web page: one line, and how to read it folded away (frame.go)
		writeHeader(text, [][]string{{"Results file:", report.Source}, {"Made:", made}, {policyLabel, policyText(report.Policy)}, {notTrustedLabel, notTrustedText(report.Trust)}},
			[]headline{{"Results file:", ""}, {"Made:", "made "}}, "")
		writeHowToRead(text, guideFor{servers: true, machines: true, refusesClassical: !report.Trust.AllowsClassicalAuthentication()})
		closeList(text)
		fmt.Fprintln(text, overview)
		return
	}
	rows := [][]string{{"Results file:", report.Source}, {"Made:", made}, {policyLabel, policyText(report.Policy)}}
	if not := notTrustedText(report.Trust); not != "" {
		rows = append(rows, []string{notTrustedLabel, not})
	}
	table(text, 0, rows)
	if text.markdown {
		fmt.Fprintln(text)
	}

	writeReadinessCounts(text, report)

	heading(text, "SERVICES")
	explain(text, "This section lists every service in the results file, with the answers of its own summary. "+worstFirst("Services"))
	rows = [][]string{{"SERVICE", "PROTOCOL", "KEY ESTABLISHMENT", strings.ToUpper(judgement.AuthenticationLabel), strings.ToUpper(judgement.StatusLabel), "REASON", "MACHINE"}}
	for _, item := range report.Services {
		keyEstablishment, proof, overall := itemAnswers(item)
		rows = append(rows, []string{item.Name, item.ProtocolName, keyEstablishment, proof, overall, reasonCell(item), machineText(item)})
	}
	readinessTable(text, rows, "No scans of services in the results file.")

	heading(text, "MACHINES")
	explain(text, "This section lists every machine scanned with `hordwise host`, with the answers of its own summary. "+worstFirst("Machines"))
	if len(report.Machines) == 0 {
		note(text, "None were found.")
		note(text, "Run `hordwise host` on each machine to see why its services are not ready.")
	}
	for _, item := range report.Machines {
		writeReadinessMachine(text, item, report.Answers)
	}

	if len(report.Images) > 0 {
		heading(text, "CONTAINER IMAGES")
		explain(text, "This section lists the container images found on the machines. Each is judged on its own software. "+worstFirst("Container images"))
		rows = [][]string{{"IMAGE", "MACHINE", "KEY ESTABLISHMENT", "REASON"}}
		for _, item := range report.Images {
			keyEstablishment, _, _ := itemAnswers(item)
			rows = append(rows, []string{item.Name, item.Machine, keyEstablishment, onOneLine(item.Reasons)})
		}
		readinessTable(text, rows, "")
	}

	if len(report.Clients) > 0 {
		heading(text, "CLIENTS")
		explain(text, "This section lists the clients recorded in listening mode, with the answers of their own summaries. "+worstFirst("Clients"))
		rows = [][]string{{"CLIENT", "PROTOCOL", "KEY ESTABLISHMENT", strings.ToUpper(judgement.AuthenticationLabel), strings.ToUpper(judgement.StatusLabel), "REASON", "MACHINE"}}
		for _, item := range report.Clients {
			keyEstablishment, proof, overall := itemAnswers(item)
			rows = append(rows, []string{clientName(item), item.ProtocolName, keyEstablishment, proof, overall, reasonCell(item), machineText(item)})
		}
		readinessTable(text, rows, "")
	}

	writeList(text, "NOT SCANNED", "This section lists the targets that have no answer, as their latest scan failed.", report.NotScanned)
	writePlainHowToRead(text, guideFor{servers: true, machines: true, refusesClassical: !report.Trust.AllowsClassicalAuthentication()})
}

// writeReadinessCounts writes how many servers, machines, clients and images
// gave each answer: key exchange, then overall (which an image does not
// have). Worst first, as the answers are listed.
func writeReadinessCounts(text *document, report *estate.Report) {
	type group struct {
		name  string
		items []estate.Item
	}
	groups := []group{{"Services", report.Services}, {"Machines", report.Machines}, {"Clients", report.Clients}}
	counts := func(first string, words []string, word func(estate.Item) string, groups []group) {
		listed := []estate.Item{}
		for _, group := range groups {
			listed = append(listed, group.items...)
		}
		words = estate.WordsFor(listed, words, word)
		names := []string{first}
		for _, answer := range words {
			names = append(names, strings.ToUpper(answer))
		}
		rows := [][]string{append(names, "TOTAL")}
		for _, group := range groups {
			row := []string{group.name}
			for _, count := range estate.CountWords(group.items, words, word) {
				row = append(row, fmt.Sprint(count))
			}
			rows = append(rows, append(row, fmt.Sprint(len(group.items))))
		}
		headedTable(text, 0, rows)
	}
	fmt.Fprintln(text)
	if none := estate.NoSoftware(report.Machines); none > 0 {
		noteAt(text, 0, fmt.Sprintf("Machines with no TLS, SSH or VPN software found: %d.", none))
	}
	// Machines and images have words of their own for key exchange, so they
	// are counted apart from the servers and clients.
	software := []group{groups[1]}
	if len(report.Images) > 0 {
		software = append(software, group{"Images", report.Images})
	}
	counts("KEY ESTABLISHMENT", estate.KeyEstablishmentWords, estate.KeyEstablishmentOf, []group{groups[0], groups[2]})
	fmt.Fprintln(text)
	counts("KEY ESTABLISHMENT", estate.MachineWords, estate.KeyEstablishmentOf, software)
	fmt.Fprintln(text)
	counts(strings.ToUpper(judgement.StatusLabel), estate.OverallWords, estate.OverallOf, groups)
}

// clientName is a client's name in a table of clients, which need not say that it is one.
// The server name it asked for tells clients of one address apart.
func clientName(item estate.Item) string {
	name := strings.TrimPrefix(item.Name, "client ")
	if item.AskedFor == "" {
		return name
	}
	address, connected, found := strings.Cut(name, " (connected")
	if found {
		connected = " (connected" + connected
	}
	return address + ", asked for " + item.AskedFor + connected
}

// notCheckedWord is shown for a topic that a machine's scan could not look into.
const notCheckedWord = "not checked"

// ownWord is the word for a machine's answer on a topic, with the answer itself. The word is
// "" if the machine has none.
func ownWord(item estate.Item, topic string) (word, answer string) {
	if slices.Contains(item.NotChecked, topic) {
		return notCheckedWord, estate.Unknown
	}
	if answer = item.AnswerFor(topic); answer == "" {
		return "", ""
	}
	return machinereport.TopicWord(answer), answer
}

// worstFirst says which order a section is in, by its title ("Services").
func worstFirst(section string) string {
	return "The " + strings.ToLower(section) + " that most need attention are listed first."
}

// itemAnswers gives an item's three answers, each marked with its level as
// in the summary it comes from.
func itemAnswers(item estate.Item) (keyEstablishment, proof, overall string) {
	sum := subject.Summary{KeyEstablishment: judgement.Line{State: item.KeyEstablishment()}, Authentication: judgement.Line{State: item.Proof()}, Status: judgement.Line{State: item.Overall()},
		RefusesClassical: item.Summary.RefusesClassical}
	return summaryValue(sum.KeyEstablishment), proofValue(sum), statusValue(sum)
}

// reasonCell is the reason beside a service's or client's answers, on one line.
func reasonCell(item estate.Item) string {
	return withAuthentication(strings.Join(item.ShortReasons(), "; "), item)
}

// withAuthentication adds why the authentication holds an item back, if it does.
func withAuthentication(reasons string, item estate.Item) string {
	why := item.AuthenticationReason()
	if reasons == "" || why == "" {
		return reasons + why
	}
	return strings.TrimSuffix(reasons, ".") + ". " + why
}

// readinessTable writes a section's table, or "None were found." and a note
// saying why when it has no rows (only the column names).
func readinessTable(text *document, rows [][]string, empty string) {
	if len(rows) == 1 {
		table(text, 2, nil)
		if empty != "" {
			note(text, empty)
		}
		return
	}
	// In plain text the three answers stay side by side, so that rows can
	// be compared, and names give up room for them.
	text.widestShort, text.widestFirst = answerColumn, answerNames
	headedTable(text, 2, rows)
	text.widestShort, text.widestFirst = 0, 0
}

// The widths readinessTable lays its plain text tables out with.
const (
	answerColumn = 24
	answerNames  = 32
)

// machineText is the MACHINE column: the machine a server or client runs
// on, which has a block of its own under MACHINES, or why that could not be told.
func machineText(item estate.Item) string {
	switch {
	case item.RunsOn != "":
		return item.RunsOn
	case item.NotLinked != "":
		return "not known: " + item.NotLinked
	}
	return ""
}

// writeReadinessMachine writes one machine's block: its answers, why, its
// certificates and the servers it runs.
func writeReadinessMachine(text *document, item estate.Item, answers []subject.MachineAnswer) {
	name := item.Name
	if item.OperatingSystem != "" {
		name += " (" + item.OperatingSystem + ")"
	}
	subheading(text, name)
	keyEstablishment, proof, overall := itemAnswers(item)
	rows := [][]string{{"Key establishment:", keyEstablishment}, {judgement.AuthenticationLabel + ":", proof}, {judgement.StatusLabel + ":", overall}}
	if item.AnswerFor(machinereport.AnswerTLS) != "" {
		rows = append(rows, []string{"TLS:", topicText(item.AnswerFor(machinereport.AnswerTLS))}, []string{"SSH:", topicText(item.AnswerFor(machinereport.AnswerSSH))})
	}
	for _, own := range answers { // VPN, data at rest
		if word, answer := ownWord(item, own.Protocol); word != "" {
			rows = append(rows, []string{own.Label + ":", markedAnswer(answer, word)})
		}
	}
	if item.TPM != "" {
		rows = append(rows, []string{"TPM:", strings.TrimPrefix(item.TPM, "TPM ")})
	}
	if len(item.Serves) > 0 {
		rows = append(rows, []string{"Serves:", strings.Join(item.Serves, ", ")})
	}
	table(text, 4, rows)

	reasons := shortenedReasons(text.subjects, item.Reasons)
	if why := item.AuthenticationReason(); why != "" {
		reasons = append([]estate.Line{{Text: why}}, reasons...)
	}
	if len(reasons) > 0 {
		label(text, 4, "Why:")
		for _, reason := range reasons {
			readinessBullet(text, 6, reason)
		}
	}
	if len(item.CertificateLines) > 0 {
		label(text, 4, "Certificates and SSH keys found:")
		for _, certificate := range firstFewCertificates(item.CertificateLines) {
			readinessBullet(text, 6, certificate)
		}
	}
}

// listAll ends the line that says how much of a list was left out.
const listAll = "To list them all, use `--format csv`, `--format html` or `--format json`."

// maxCertificateLines is how many of a machine's certificates are listed;
// the CSV, web page and JSON list them all.
const maxCertificateLines = 5

// firstFewCertificates keeps the first few certificates, and says how many
// were left out.
func firstFewCertificates(lines []estate.Line) []estate.Line {
	if len(lines) <= maxCertificateLines+1 { // "1 more" would take as much room as the line
		return lines
	}
	kept := slices.Clone(lines[:maxCertificateLines])
	return append(kept, estate.Line{Text: fmt.Sprintf("%d more are not shown. "+listAll, len(lines)-maxCertificateLines)})
}

// shortenedReasons leaves out all but the first few of a kind the finders
// say there can be dozens of (a developer's Go programs), which would bury
// everything else. The CSV, web page and JSON list them all.
func shortenedReasons(subjects subject.Set, reasons []estate.Line) []estate.Line {
	for _, finder := range subjects.Finders {
		if crowded, ok := finder.(subject.Crowded); ok {
			reasons = shortenCrowd(reasons, crowded)
		}
	}
	return reasons
}

// shortenCrowd keeps the first few reasons of one crowded kind, and says
// how many more there are where the last kept one was.
func shortenCrowd(reasons []estate.Line, crowded subject.Crowded) []estate.Line {
	prefix, limit, plural := crowded.Crowd()
	starts := func(reason estate.Line) bool { return strings.HasPrefix(reason.Text, prefix) }
	all := 0
	for _, reason := range reasons {
		if starts(reason) {
			all++
		}
	}
	if all <= limit+1 { // "1 more" would take as much room as the reason
		return reasons
	}
	kept := []estate.Line{}
	count, after := 0, 0 // after: where the "and more" line goes
	for _, reason := range reasons {
		if starts(reason) {
			count++
			if count > limit {
				continue
			}
			after = len(kept) + 1
		}
		kept = append(kept, reason)
	}
	return slices.Insert(kept, after, estate.Line{Text: fmt.Sprintf("%d more %s are not shown. "+listAll, all-limit, plural)})
}
