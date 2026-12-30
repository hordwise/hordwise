package estate

import (
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// Line is one entry of an item's lists: a reason for its answer, or one of its
// certificates or SSH keys. A report that is read puts the path and the advice
// on lines of their own, in the same way for both lists.
type Line struct {
	Text   string   // what it is, what uses it and what was found
	Paths  []string // the files, folders or stores it is in; empty if there are none
	Advice string   // what can be done about it, without its label; "" if there is none
}

// String is the whole of it on one line, for CSV, JSON and table cells.
func (l Line) String() string {
	line := l.Text
	if len(l.Paths) > 0 {
		line += " (" + strings.Join(l.Paths, ", ") + ")"
	}
	if l.Advice != "" {
		line += wording.Advice + l.Advice
	}
	return line
}

// MarshalText has JSON write a string.
func (l Line) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// plainLines are lines that are only text.
func plainLines(texts ...string) []Line {
	lines := make([]Line, len(texts))
	for i, text := range texts {
		lines[i].Text = text
	}
	return lines
}

// reasonLine is the line of a part that is a reason for a machine's or image's
// answer: "GnuTLS 3.8.12 (TLS, used by chronyd): this copy ...". use says what
// uses it, "" if that is not known. All that is said about it is in one pair of
// brackets, and one colon comes before the reason.
func reasonLine(part machinereport.PartGroup, use string) Line {
	name, about := part.Label, []string{machinereport.AnswerLabel(part.Protocol)}
	if name == "" {
		name = part.What
		// A name with its own brackets gives what is in them to the others:
		// "WireGuard tunnel wg0 (wg-quick)".
		if start, inside, found := strings.Cut(name, " ("); found && strings.HasSuffix(inside, ")") && strings.Count(inside, ")") == 1 {
			name, about = start, append(about, strings.TrimSuffix(inside, ")"))
		}
	}
	for _, more := range []string{part.Detail, bundled(part.PQPart), use} {
		if more != "" {
			about = append(about, more)
		}
	}
	why, advice, _ := strings.Cut(part.Why, wording.Advice)
	return Line{Text: name + " (" + strings.Join(about, ", ") + "): " + why, Paths: pathLine(part.PQPart, part.Copies()), Advice: advice}
}

// bundled says that a library came with other software, "" if it did not.
func bundled(part machinereport.PQPart) string {
	if part.Bundled {
		return "bundled copy"
	}
	return ""
}

// pathLine is where a part is: "/lib/a (and 1 more copy) in a container".
// copies is that of its group. There is no line for a part that is nowhere in particular.
func pathLine(part machinereport.PQPart, copies string) []string {
	path := part.Place()
	if path != "" {
		path += copies
	}
	if part.In != "" {
		path += " in " + part.In
	}
	if path = strings.TrimSpace(path); path != "" {
		return []string{path}
	}
	return nil
}

// joinSame puts lines that say the same about different places together, under the
// first of them, so that a report says it once with all the paths below it.
func joinSame(lines []Line) []Line {
	joined := []Line{}
	for _, line := range lines {
		i := slices.IndexFunc(joined, func(earlier Line) bool {
			return earlier.Text == line.Text && earlier.Advice == line.Advice && len(earlier.Paths) > 0 && len(line.Paths) > 0
		})
		if i < 0 {
			joined = append(joined, line)
			continue
		}
		joined[i].Paths = slices.Concat(joined[i].Paths, line.Paths)
	}
	return joined
}
