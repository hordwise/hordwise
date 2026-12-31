package doccheck

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The pages use quotation marks only for the exact words of a message, or of another source:
//
//   - an answer or phrase that Hordwise shows is in italics (*No PQ*), and so is a new term where
//     it is explained;
//   - a heading, button or menu to look for is in bold;
//   - what is typed, and the names of files, options and settings, are code;
//   - a heading of the page needs none of these.
//
// A program cannot tell a quotation from a label, which is why the quotations are listed here.

// quotations are the words that the pages quote.
var quotations = []string{
	"A valid TLS certificate is not configured to accept strict connections", // SQL Server
	"handshake failure",  // a TLS alert
	"no proposal chosen", // an IKE message, as is the next
	"wrong key",
	"permission denied", // from an operating system
	"In the right hands, a fix list. In the wrong hands, a way in. Share with care.", // a web report's warning
}

var (
	codeBlock = regexp.MustCompile("(?ms)^[ \t]*```.*?^[ \t]*```")
	quoted    = regexp.MustCompile(`"([^"]+)"|“([^”]+)”`)
)

// needlessQuotes lists the phrases in quotation marks that are not one of quotations. A phrase may
// run on to the next line.
func needlessQuotes(content string) []string {
	text := codeBlock.ReplaceAllString(strings.ReplaceAll(content, "\r\n", "\n"), "")
	text = codeSpan.ReplaceAllString(text, "`x`")
	var found []string
	for _, m := range quoted.FindAllStringSubmatch(text, -1) {
		if phrase := strings.Join(strings.Fields(m[1]+m[2]), " "); !slices.Contains(quotations, phrase) {
			found = append(found, phrase)
		}
	}
	return found
}

func TestPagesQuoteOnlyMessages(t *testing.T) {
	pages := append(guidePages(t), matches(t, "docs/releases/*.md")...)
	for _, path := range append(pages, "../../README.md", "../../SECURITY.md") {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, phrase := range needlessQuotes(string(content)) {
			t.Errorf("%s: use italics for what Hordwise shows, or bold for a heading, in place of quotation marks (a real quotation goes in quotations): %q", path, phrase)
		}
	}
}

func TestNeedlessQuotes(t *testing.T) {
	for text, want := range map[string]int{
		`The answer is "No PQ".`:                            1,
		`The answer is “No PQ”.`:                            1,
		"The answer is \"not\nready\".":                     1,
		`It says *No PQ*, under **Problems**.`:              0,
		"Go answers \"handshake\nfailure\".":                0,
		"Type `--name \"a b\"` here.":                       0,
		"```sh\nhordwise report --name \"a b\"\n```\nDone.": 0,
	} {
		if got := needlessQuotes(text); len(got) != want {
			t.Errorf("%q: found %q, want %d", text, got, want)
		}
	}
}
