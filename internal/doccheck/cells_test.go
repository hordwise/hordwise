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
//   - code, such as `--sni`, or words in quotation marks, as they are what is typed or shown;
//   - a name with a capital, digit or dot further on, such as macOS, strongSwan and x25519;
//   - one of lowerCaseNames.
//
// A cell that is a sentence, or holds several, ends in a full stop. A phrase does not.

// lowerCaseNames are products and programs that write their names in lower case.
var lowerCaseNames = []string{
	"apk", "apt", "coturn", "ejabberd", "exim", "httpd", "irssi", "jq", "libcoap", "lighttpd",
	"nginx", "nmap", "ocserv", "pacman", "pkg", "rpm", "sieve-connect", "stunnel", "vsftpd",
}

// firstWord finds a word at the start of a cell, after the signs of bold, italic and a link.
var firstWord = regexp.MustCompile(`^[*_\[]*(\pL[\pL\pN.\-]*)`)

// tableCells lists the text of every cell in the page's tables.
func tableCells(content string) []string {
	var cells []string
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
	for _, cell := range tableCells(content) {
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

// unfinishedCells lists the cells that hold more than one sentence, and have no full stop at the
// end. Whether a cell with no full stop at all is a sentence or a phrase is left to the writer.
func unfinishedCells(content string) []string {
	var found []string
	for _, cell := range tableCells(content) {
		// Dots inside code, and the addresses of links, end no sentence.
		text := codeSpan.ReplaceAllString(linkSyntax.ReplaceAllString(cell, "$1"), "`x`")
		if newSentence.MatchString(text) && !sentenceEnd.MatchString(text) {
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
		"| One thing. Then another |":                     1,
		"| Remove it. `x` is safer |":                     1,
		"| One thing. Then another. | A phrase |":         0,
		"| One thing. (Then another.) |":                  0,
		"| `a. B` in code | See [a. B](c.md) at 5.4 |":    1, // the link's words count, the code's do not
		"| OpenSSL 3.5 or later | Python's list, 1.2 A |": 0,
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
