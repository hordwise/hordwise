package output

import (
	"fmt"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/subject"
)

// drawing is what a subject draws with (subject.Drawing). It is the report
// document with the layout helpers of this package, so a subject's section
// looks like every other and comes out as text, Markdown or HTML alike:
// the document decides, not the subject.
type drawing struct{ text *document }

var _ subject.Drawing = drawing{}

func (d drawing) Section(title, sentence string) {
	if sentence == "" {
		section(d.text, title) // the standard sentence for this title, if there is one
		return
	}
	heading(d.text, title)
	explain(d.text, sentence)
}
func (d drawing) Heading(title string)          { heading(d.text, title) }
func (d drawing) Banner(capitals, title string) { banner(d.text, capitals, title) }
func (d drawing) Subheading(title string)       { subheading(d.text, title) }
func (d drawing) OpenTopic()                    { openTopic(d.text) }
func (d drawing) Explain(sentence string)       { explain(d.text, sentence) }

// Table is a table of facts. A reason is shown as a sentence starts.
func (d drawing) Table(indent int, rows [][]string) {
	shown := [][]string{}
	for _, row := range rows {
		if len(row) == 2 && row[0] == "Reason:" {
			row = []string{row[0], capitalReason(row[1])}
		}
		shown = append(shown, row)
	}
	table(d.text, indent, shown)
}

func (d drawing) HeadedTable(indent int, rows [][]string) { headedTable(d.text, indent, rows) }
func (d drawing) NamedTable(indent int, names []string, rows [][]string) {
	if reason := slices.Index(names, "REASON"); reason >= 0 { // as in the software tables
		shown := [][]string{}
		for _, row := range rows {
			row = slices.Clone(row)
			row[reason] = capitalReason(row[reason])
			shown = append(shown, row)
		}
		rows = shown
	}
	namedTable(d.text, indent, names, rows)
}

// List is a titled list: a section of the report, or a part of the topic
// being drawn.
func (d drawing) List(title string, items []string) {
	if !d.text.topic.open() {
		writeList(d.text, title, "", items)
		return
	}
	if len(items) == 0 {
		return
	}
	subheading(d.text, title)
	for _, item := range items {
		bullet(d.text, item)
	}
}
func (d drawing) Line(indent int, text string)   { line(d.text, indent, text) }
func (d drawing) Label(indent int, text string)  { label(d.text, indent, text) }
func (d drawing) Note(text string)               { note(d.text, text) }
func (d drawing) NoteAt(indent int, text string) { noteAt(d.text, indent, text) }
func (d drawing) Bullet(text string)             { bullet(d.text, text) }

// Gap is a blank line. Plain text has one already if the last line is empty.
func (d drawing) Gap() {
	if d.text.html || d.text.markdown {
		fmt.Fprintln(d.text)
		return
	}
	blankLine(d.text)
}

func (d drawing) Finding(name, about string, problems []string) {
	nameNextFinding(d.text, name)
	findingBullet(d.text, levelBad, judgement.Finding{Text: about, Reasons: problems})
}

func (d drawing) Summary(s subject.Summary) {
	summaryLines(d.text, s)
}
func (d drawing) Findings(v *judgement.Report, problems []string) {
	writeVerdictFindings(d.text, v, problems)
}
func (d drawing) Notes(notes []string, v *judgement.Report) {
	writeList(d.text, "NOTES", "", notesWith(scanSentences(readableNotes(notes)), v))
}
func (d drawing) Problems(problems []string) {
	writeLastDetail(d.text) // PROBLEMS always follows the details, and NOTES may follow it
	writeList(d.text, "PROBLEMS", "", scanSentences(problems))
}

func (d drawing) VerdictSuffix(v judgement.Verdict) string { return withVerdict(v) }
func (d drawing) VerdictCell(v judgement.Verdict) string   { return verdictText(v) }
func (d drawing) NotAssessed(reason string) string         { return notAssessed(reason) }
func (d drawing) NotAssessedSuffix(reason string) string   { return notAssessedSuffix(reason) }
func (d drawing) RootVerdict(v judgement.Verdict) string {
	return rootVerdict(v)
}
func (d drawing) PolicyColumn(v judgement.Verdict, also []string) string {
	return policyColumn(v, also)
}
func (d drawing) ExtraReasonsCell(v judgement.Verdict) string {
	return reasonsText(v.Classification, extraReasons(v))
}
func (d drawing) ExtraReasons(v judgement.Verdict) []string { return extraReasons(v) }
func (d drawing) ClassCell(classification string, reasons []string) string {
	return reasonsText(classification, reasons)
}
func (d drawing) AddReason(cell, reason string) string { return addReason(cell, reason) }
func (d drawing) CellList(items ...string) string      { return cellList(items...) }
func (d drawing) LongList(label string, items []string) string {
	return popupList(d.text, label, items, false, strings.Join(items, ", "))
}
func (d drawing) AnswerText(answer string) string { return answerText(answer) }
func (d drawing) TopicText(answer string) string  { return topicText(answer) }

func (d drawing) YesNo(value bool) string         { return yesNo(value) }
func (d drawing) NoneIfEmpty(value string) string { return noneIfEmpty(value) }

func (d drawing) VerdictColumn() string { return verdictColumn }
