package doccheck

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// The text in a table's cell starts with a capital letter, on every published page. This does not
// hold for the reports that Hordwise makes, where tables also lay things out.
//
// A cell may still start with something that has its own spelling:
//
//   - code, such as `--sni`, or words in quotation marks, as they are what is typed or quoted;
//   - a name with a capital, digit or dot further on, such as macOS, strongSwan and x25519;
//   - one of lowerCaseNames.
//
// A sentence in a cell ends in a full stop, and an instruction ("Scan it again.") is a sentence. A
// name, a link, code or a value has none.

// lowerCaseNames are products and programs that write their names in lower case.
var lowerCaseNames = []string{
	"apk", "apt", "coturn", "ejabberd", "exim", "httpd", "irssi", "jq", "libcoap", "lighttpd",
	"nginx", "nmap", "ocserv", "pacman", "pkg", "rpm", "sieve-connect", "stunnel", "vsftpd",
}

// firstWord finds a word at the start of a cell, after the signs of bold, italic and a link.
var firstWord = regexp.MustCompile(`^[*_\[]*(\pL[\pL\pN.\-]*)`)

// ruleLine is the line of dashes between a table's headings and its rows.
var ruleLine = regexp.MustCompile(`^\|[\s\-|:]+$`)

// tableCells lists the text of every cell in the page's tables, with or without the headings of
// their columns.
func tableCells(content string, headings bool) []string {
	var cells []string
	lastRow := 0 // where the cells of the row before this one start
	inBlock := false
	for _, line := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "```") {
			inBlock = !inBlock
			continue
		}
		if inBlock || !strings.HasPrefix(line, "|") {
			continue
		}
		if ruleLine.MatchString(line) {
			if !headings {
				cells = cells[:lastRow]
			}
			continue
		}
		lastRow = len(cells)
		// "\|" is a sign in the text, and not the edge of a cell.
		for _, cell := range strings.Split(strings.ReplaceAll(line, `\|`, " "), "|") {
			cells = append(cells, strings.TrimSpace(cell))
		}
	}
	return cells
}

// lowerCaseCells lists the cells of the page's tables that should start with a capital letter.
func lowerCaseCells(content string) []string {
	var found []string
	for _, cell := range tableCells(content, true) {
		m := firstWord.FindStringSubmatch(cell)
		if m == nil || !unicode.IsLower([]rune(m[1])[0]) {
			continue
		}
		word := strings.TrimRight(m[1], ".-")
		ownSpelling := strings.ContainsFunc(word, func(r rune) bool {
			return unicode.IsUpper(r) || unicode.IsDigit(r) || r == '.'
		})
		if !ownSpelling && !slices.Contains(lowerCaseNames, word) {
			found = append(found, cell)
		}
	}
	return found
}

var (
	codeSpan    = regexp.MustCompile("`[^`]*`")
	newSentence = regexp.MustCompile(`[^.\s][.?!]\)? +[*\["(]*[\p{Lu}` + "`" + `]`)
	sentenceEnd = regexp.MustCompile(`[.?!][)*"]*$`)
)

// instructions are words that start one. Words that can also be a noun at the start of a cell are
// here too, if no page uses them in that way.
var instructions = []string{
	"Add", "Ask", "Change", "Check", "Choose", "Compare", "Copy", "Decide", "Download", "Find", "Follow",
	"Give", "Import", "Judge", "Keep", "Label", "Leave", "Link", "List", "Listen", "Look", "Make", "Open",
	"Print", "Read", "Record", "Remove", "Report", "Run", "Save", "Scan", "Search", "See", "Send", "Set",
	"Share", "Show", "Skip", "Start", "Stop", "Switch", "Take", "Turn", "Update", "Upgrade", "Use", "Wait", "Write",
}

// wholeLink is a cell that holds only a link, whose text is often the title of a page.
var wholeLink = regexp.MustCompile(`^\[[^\]]*\]\([^)]*\)$`)

// isInstruction says whether a cell tells the reader to do something.
func isInstruction(cell, text string) bool {
	words := strings.Fields(strings.TrimLeft(text, "*_["))
	return len(words) > 1 && slices.Contains(instructions, strings.TrimRight(words[0], ",:")) &&
		!wholeLink.MatchString(cell) && !strings.HasPrefix(text, "Check Point") // a company
}

// unfinishedCells lists the cells that hold an instruction or several sentences, and have no full
// stop at the end. It cannot tell any other sentence from a phrase, which is left to the writer.
func unfinishedCells(content string) []string {
	var found []string
	for _, cell := range tableCells(content, false) {
		// Dots inside code, and the addresses of links, end no sentence.
		text := codeSpan.ReplaceAllString(linkSyntax.ReplaceAllString(cell, "$1"), "`x`")
		if (newSentence.MatchString(text) || isInstruction(cell, text)) && !sentenceEnd.MatchString(text) {
			found = append(found, cell)
		}
	}
	return found
}

// checkCells reports what a check finds in the tables of the published pages.
func checkCells(t *testing.T, problem string, check func(content string) []string) {
	t.Helper()
	pages := append(guidePages(t), matches(t, "docs/releases/*.md")...)
	for _, path := range append(pages, "../../README.md", "../../SECURITY.md") {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, cell := range check(string(content)) {
			t.Errorf("%s: %s: %q", path, problem, cell)
		}
	}
}

func TestTableCellsStartWithACapital(t *testing.T) {
	checkCells(t, "start this table cell with a capital letter", lowerCaseCells)
}

func TestTableCellsEndTheirSentences(t *testing.T) {
	checkCells(t, "end the last sentence of this table cell with a full stop", unfinishedCells)
}

func TestUnfinishedCells(t *testing.T) {
	for line, want := range map[string]int{
		"| One thing. Then another |":                                             1,
		"| Remove it. `x` is safer |":                                             1,
		"| One thing. Then another. | A phrase |":                                 0,
		"| One thing. (Then another.) |":                                          0,
		"| `a. B` in code | See [a. B](c.md) at 5.4 |":                            1, // the link's words count, the code's do not
		"| Download it and check it | [Check your clients](a.md) | Check Point |": 1,
		"| Scan it again. | [Scan a service](a.md), or a list of them |":          1,
		"| Report section |\n| --- |\n| Scan it again |":                          1, // a heading is not a sentence
		"| OpenSSL 3.5 or later | Python's list, 1.2 A |":                         0,
	} {
		if got := unfinishedCells(line); len(got) != want {
			t.Errorf("%q: found %q, want %d", line, got, want)
		}
	}
}

// The check itself: what it notices, and what it leaves alone.
func TestLowerCaseCells(t *testing.T) {
	for line, want := range map[string]int{
		"| Name | the name | **no** | [a link](a.md) |":   3,
		"| Name | The name | **No** | [A link](a.md) |":   0,
		"| nginx, Apache | macOS | x25519 | strongSwan |": 0,
		"| `--sni NAME` | \"not seen\" | 443 | --- |":     0,
		"| One \\| two | Three |":                         0,
		"not a table":                                     0,
		"```\n| in a sample |\n```":                       0,
	} {
		if got := lowerCaseCells(line); len(got) != want {
			t.Errorf("%q: found %q, want %d", line, got, want)
		}
	}
}
