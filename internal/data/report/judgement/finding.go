package judgement

import "strings"

// Finding is one line of a report's lists of findings: what was found, and the
// reasons for its verdict, kept apart so that a report that is read can give
// each a line of its own.
type Finding struct {
	// Text names what was found: "2 key establishment methods: a, b". Some
	// findings about a machine hold their reasons here, beside what each is for.
	Text string

	// Classification is Compliant or NotPreferred in the list of compliant
	// findings, which has both, and "" in the others.
	Classification string

	Reasons []string

	// Item and Problems are a finding about a machine in its parts, for a section that
	// draws each problem on a line of its own: what it is about, and every problem with
	// its reason. Text has all of it. They are empty for an item that fails as a whole.
	Item     string
	Problems []string

	// Places are where the item was found, if there are too many to name in Text: a
	// report gives each a line of its own.
	Places []string

	// FutureOnly says that only a quantum computer could break the item: it is sound today.
	FutureOnly bool
}

// String is the whole finding on one line, as JSON has it:
// "Protocol version: TLS 1.2 (compliant-not-preferred; the reason)".
func (f Finding) String() string {
	said := f.Reasons
	if f.Classification != "" {
		said = append([]string{f.Classification}, said...)
	}
	line := f.Text
	if len(said) > 0 {
		line += " (" + strings.Join(said, "; ") + ")"
	}
	if len(f.Places) > 0 {
		line += ": " + strings.Join(f.Places, ", ")
	}
	return line
}

// MarshalText has JSON write a string.
func (f Finding) MarshalText() ([]byte, error) { return []byte(f.String()), nil }

// UnmarshalText reads that string back, all of it as the text: a reason can
// hold a semicolon, so the reasons cannot be told apart again.
func (f *Finding) UnmarshalText(text []byte) error {
	*f = Finding{Text: string(text)}
	return nil
}

// Findings is a list of them.
type Findings []Finding

// Lines is each finding on one line.
func (list Findings) Lines() []string {
	lines := make([]string, len(list))
	for i, finding := range list {
		lines[i] = finding.String()
	}
	return lines
}

// PlainFindings are findings that are only text.
func PlainFindings(texts ...string) Findings {
	list := make(Findings, len(texts))
	for i, text := range texts {
		list[i].Text = text
	}
	return list
}
