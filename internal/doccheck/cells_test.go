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

// lowerCaseNames are products and programs that write their names in lower case.
var lowerCaseNames = []string{
	"apk", "apt", "coturn", "ejabberd", "exim", "httpd", "irssi", "jq", "libcoap", "lighttpd",
	"nginx", "nmap", "ocserv", "pacman", "pkg", "rpm", "sieve-connect", "stunnel", "vsftpd",
}

// firstWord finds a word at the start of a cell, after the signs of bold, italic and a link.
var firstWord = regexp.MustCompile(`^[*_\[]*(\pL[\pL\pN.\-]*)`)

// lowerCaseCells lists the cells of the page's tables that should start with a capital letter.
func lowerCaseCells(content string) []string {
	var found []string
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
			cell = strings.TrimSpace(cell)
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
	}
	return found
}

func TestTableCellsStartWithACapital(t *testing.T) {
	pages := append(guidePages(t), matches(t, "docs/releases/*.md")...)
	for _, path := range append(pages, "../../README.md", "../../SECURITY.md") {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, cell := range lowerCaseCells(string(content)) {
			t.Errorf("%s: start this table cell with a capital letter: %q", path, cell)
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
