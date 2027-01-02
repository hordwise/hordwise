package output

// This file lays the readiness report out as one self-contained web page: the data,
// the styles and the small script are all in the file, so it opens in any
// browser with no server and no internet.
//
// The page comes from readiness.html. html/template escapes everything put
// into it, which matters because names and banners come from the machines
// scanned.

import (
	_ "embed"
	"fmt"
	"html"
	"html/template"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/judge/estate"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// The overview of the readiness report is written apart from its page, so
// that every page that has one (the readiness page, "report --full" and the
// page of several targets) has the same boxes, filters and sorting (see
// overviewHTML): overviewPage is its template, overviewCSS its styles, every
// rule of which starts with ".overview" so that they cannot change the rest
// of a page, and overviewScript its script. The page around it is the one
// every web report has (html.go).
//
//go:embed overview.html
var overviewPage string

//go:embed overview.css
var overviewCSS string

//go:embed overview.js
var overviewScript string

// ownAnswer is one of a machine's answers beside TLS and SSH, as the page
// writes it: its name, its word and the style for that (see overview.css).
type ownAnswer struct{ Name, Word, Class string }

// ownAnswers lists those the machine has.
func ownAnswers(answers []subject.MachineAnswer, item estate.Item) []ownAnswer {
	found := []ownAnswer{}
	for _, own := range answers {
		if word, answer := ownWord(item, own.Protocol); word != "" {
			found = append(found, ownAnswer{midSentence(own.Label), word, answer})
		}
	}
	return found
}

// midSentence gives a label as written inside a sentence: "Data at rest"
// becomes "data at rest", and "VPN" stays.
func midSentence(label string) string {
	if len(label) > 1 && label[1] >= 'a' && label[1] <= 'z' {
		return strings.ToLower(label[:1]) + label[1:]
	}
	return label
}

// readinessSection is one table of the page. Prefix is the letter its row
// references start with (S1, M1, I1, C1).
type readinessSection struct {
	Title, NameHeading, ServiceHeading, Empty string
	Items                                     []estate.Item
	KeyEstablishment, Overall                 []tally // Overall is empty for images
	// Certificates and Links say whether the table has the columns "Certificate
	// or host key" and "PQ readiness", and "Runs on". An image has neither: it is
	// judged on its software alone, and its machine is in its own column.
	Certificates, Links bool
	NoSoftware          int
	Prefix              string
}

// tally is how many of a section's items gave one answer.
type tally struct {
	Count       int
	Word, Class string
}

// pageSection makes a section of the page, counting its items' answers.
func pageSection(title, name, service, empty, prefix string, items []estate.Item) readinessSection {
	keyEstablishmentWords := estate.KeyEstablishmentWords
	if prefix == "M" || prefix == "I" { // machines and images have their own
		keyEstablishmentWords = estate.MachineWords
	}
	count := func(words []string, word func(estate.Item) string) []tally {
		tallies := []tally{}
		words = estate.WordsFor(items, words, word)
		for i, n := range estate.CountWords(items, words, word) {
			class := pageClass(words[i])
			if n == 0 { // a colour would look like a finding
				class = noneClass
			}
			tallies = append(tallies, tally{n, words[i], class})
		}
		return tallies
	}
	made := readinessSection{Title: title, NameHeading: name, ServiceHeading: service, Empty: empty, Items: items,
		KeyEstablishment: count(keyEstablishmentWords, estate.KeyEstablishmentOf), NoSoftware: estate.NoSoftware(items), Prefix: prefix}
	if prefix != "I" { // a container image has no overall answer
		made.Certificates, made.Links = true, true
		made.Overall = count(estate.OverallWords, estate.OverallOf)
		// "Key exchange not ready" is counted once, in the colour of the
		// worst of them (see overallClass).
		notReady := &made.Overall[slices.Index(estate.OverallWords, judgement.KeyEstablishmentNotReady)]
		if notReady.Count > 0 {
			notReady.Class = levelClass(levelFair)
		}
		if slices.ContainsFunc(items, func(item estate.Item) bool {
			return statusLevel(item.Summary) == levelBad // only this answer can be
		}) {
			notReady.Class = levelClass(levelBad)
		}
	}
	return made
}

// noneClass is the page's grey for an answer that is nothing to look into.
const noneClass = "none"

// pageClass is the page's colour for an answer's word: the same level as in
// the other reports, under this page's names for them.
func pageClass(word string) string {
	if word == judgement.NoneFound || word == judgement.NotApplicable { // grey, but nothing that needs attention (overview.js)
		return noneClass
	}
	return levelClass(summaryLevel(word))
}

// levelClass is the page's name for a level.
func levelClass(level string) string {
	switch level {
	case levelGood:
		return "yes"
	case levelFair:
		return "partly"
	case levelBad:
		return "no"
	}
	return "unknown"
}

// overallClass is pageClass for an item's overall answer (see statusLevel).
func overallClass(item estate.Item) string {
	if word := item.Overall(); word == judgement.NoneFound || word == judgement.NotApplicable {
		return pageClass(item.Overall())
	}
	return levelClass(statusLevel(item.Summary))
}

// refLine is one entry of a list in a row, with the reference people can
// use to talk about it: the row's own reference, a dot and its number
// with a letter for what it is ("M1.r7" for a reason, "M1.c2" for a certificate).
type refLine struct {
	Ref string
	estate.Line
}

// refLines numbers the entries of one row's list. The reference of an
// entry does not change when the table is sorted or filtered.
func refLines(row, kind string, entries []estate.Line) []refLine {
	lines := make([]refLine, len(entries))
	for i, entry := range entries {
		lines[i] = refLine{row + "." + kind + strconv.Itoa(i+1), entry}
	}
	return lines
}

// servesLines are the services that a machine runs, each with its protocol and the
// reference of its own row. i is the machine's place in the report's list.
func servesLines(report *estate.Report, i int) []refLine {
	lines := []refLine{}
	for _, name := range report.Machines[i].Serves {
		line := refLine{Line: estate.Line{Text: name}}
		for j, service := range report.Services {
			if service.Name == name && report.MachineNumber(service) == i+1 {
				line.Ref, line.Text = "S"+strconv.Itoa(j+1), name+", "+service.ProtocolName
				break
			}
		}
		lines = append(lines, line)
	}
	return lines
}

// linesPopup is the button for one list of a row, and the popover with the list:
// its lines are sentences, far too long for the column the button is in. The
// heading names the row's server or machine, which the popover may cover.
func linesPopup(label, name string, lines []refLine) template.HTML {
	var table strings.Builder
	table.WriteString(`<table class="inner"><tbody>`)
	exact := func(piece string) string { return markExact(oneLine(piece), html.EscapeString) }
	for _, line := range lines {
		words := codeSpans(line.Text, exact)
		for _, under := range append(slices.Clone(line.Paths), adviceLine(line.Line)) {
			if under != "" {
				words += `<span class="fix">` + codeSpans(under, exact) + `</span>`
			}
		}
		fmt.Fprintf(&table, `<tr><td class="ref">%s</td><td>%s</td></tr>`, html.EscapeString(line.Ref), words)
	}
	table.WriteString("</tbody></table>")
	return template.HTML(popupFrame(label, "popup lines", name+": "+label, table.String()))
}

// overviewData is what the overview's template shows. parts has the number
// of the report each row links to, by the letter its references start with
// (S, M, C); it is nil on a page with no reports after it.
func overviewData(report *estate.Report, parts map[string][]int) map[string]any {
	// The sites, for the filter.
	seen := map[string]bool{}
	sites := []string{}
	for _, items := range [][]estate.Item{report.Services, report.Machines, report.Clients, report.Images} {
		for _, item := range items {
			if item.Site != "" && !seen[item.Site] {
				seen[item.Site] = true
				sites = append(sites, item.Site)
			}
		}
	}
	sort.Strings(sites)
	all := slices.Concat(report.Services, report.Machines, report.Clients, report.Images)

	sections := []readinessSection{
		pageSection("Services", "Service", "Protocol", "No scans of services in the results file.", "S", report.Services),
		pageSection("Machines", "Machine", "Operating system", "No host scans in the results file. Run `hordwise host` on each machine to see why services are not ready.", "M", report.Machines),
	}
	if len(report.Images) > 0 { // most machines have none, which is nothing to report
		sections = append(sections, pageSection("Container images", "Image", "Machine", "", "I", report.Images))
	}
	sections = append(sections, pageSection("Clients", "Client", "Protocol", "There are no clients in the results file. To record some, use `hordwise listen`.", "C", report.Clients))

	return map[string]any{
		"Report":           report,
		"Made":             report.Made.Format("2006-01-02 15:04 UTC"),
		"Sites":            sites,
		"KeyEstablishment": estate.WordsFor(all, estate.AllKeyEstablishmentWords, estate.KeyEstablishmentOf),
		"Overall":          estate.WordsFor(all, estate.OverallWords, estate.OverallOf),
		"Parts":            parts,
		// ReportCount is how many reports follow the overview, if any do.
		"ReportCount": reportCount(parts),
		"Sections":    sections,
	}
}

// reportCount is how many reports the parts say follow the overview: each
// is linked from one or more rows, by its number.
func reportCount(parts map[string][]int) int {
	most := 0
	for _, numbers := range parts {
		for _, number := range numbers {
			most = max(most, number)
		}
	}
	return most
}

// overviewTemplate parses the overview's template, with the template of a
// piece of page to put it in.
func overviewTemplate(report *estate.Report, page string) (*template.Template, error) {
	return template.New("report").Funcs(template.FuncMap{
		// exact escapes the text, and draws the paths and exact names in it as such (paths.go).
		"exact": func(text string) template.HTML { return template.HTML(markExact(text, html.EscapeString)) },
		// name is for a narrow column of names: it escapes the text, and lets it wrap after a dot.
		"name":  func(text string) template.HTML { return template.HTML(breakableName(text)) },
		"word":  machinereport.TopicWord,
		"class": func(answer string) string { return strings.Fields(answer + " x")[0] },
		// machine is the reference of the row of the machine that an item is on, or "".
		"machine": func(item estate.Item) string {
			if number := report.MachineNumber(item); number > 0 {
				return "M" + strconv.Itoa(number)
			}
			return ""
		},
		"code":         func(text string) template.HTML { return template.HTML(codeSpans(text, html.EscapeString)) },
		"serves":       func(i int) []refLine { return servesLines(report, i) },
		"serviceCount": func(lines []refLine) string { return wording.Count(len(lines), "service") },
		"clientName":   clientName,
		// A reader can sort the page's tables by any column.
		"worstFirst": func(section string) string { return "By default, " + midSentence(worstFirst(section)) },
		"ref":        func(prefix string, i int) string { return prefix + strconv.Itoa(i+1) },

		"mark":    pageClass,
		"overall": overallClass,
		"proof": func(item estate.Item) string {
			if word := item.Proof(); word != judgement.ProofNoneFound {
				return levelClass(proofLevel(word, item.Summary.RefusesClassical))
			}
			return noneClass
		},
		"keyEstablishmentRank": func(word string) int { return slices.Index(estate.AllKeyEstablishmentWords, word) },
		"overallRank":          func(word string) int { return slices.Index(estate.OverallWords, word) },
		"lines":                refLines,
		"popup":                linesPopup,
		"reasonCount":          func(reasons []estate.Line) string { return wording.Count(len(reasons), "reason") },
		"own":                  func(item estate.Item) []ownAnswer { return ownAnswers(report.Answers, item) },
	}).Funcs(template.FuncMap{
		// part is the number of the report that row i of a section links
		// to, or 0 if it has none.
		"part": func(parts map[string][]int, prefix string, i int) int {
			if numbers := parts[prefix]; i < len(numbers) {
				return numbers[i]
			}
			return 0
		},
	}).Parse(overviewPage + page)
}

// overviewHTML writes the overview of the readiness report as a piece of a
// web page: the boxes of totals, the search and menus, and a table for each
// kind of thing. The page it goes into has to hold overviewCSS and
// overviewScript. A row links to its report with the number parts gives it.
func overviewHTML(report *estate.Report, parts map[string][]int) (string, error) {
	parsed, err := overviewTemplate(report, `{{define "piece"}}<div class="overview">{{template "overview" .}}</div>{{end}}`)
	if err != nil {
		return "", err
	}
	var piece strings.Builder
	if err := parsed.ExecuteTemplate(&piece, "piece", overviewData(report, parts)); err != nil {
		return "", err
	}
	return piece.String(), nil
}

// WriteReadinessHTML writes the readiness report as a web page: the page
// every report has, with the overview in it.
func WriteReadinessHTML(w io.Writer, report *estate.Report) error {
	overview, err := overviewHTML(report, nil)
	if err != nil {
		return err
	}
	text := &document{html: true}
	writeReadiness(text, report, overview)
	return writeOut(w, text)
}
