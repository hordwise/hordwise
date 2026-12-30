package doccheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// These tests keep two habits out of what people read: the pages in docs/, and every
// sentence that the program can show.
//
//   - "so" as a joining word ("none are listed, so OpenSSL uses its own"). It does not read
//     well, and "as", "because", "which means" or a second sentence always does the job.
//   - "get" and its forms ("the client gets it"), which say less than "is given", "receives",
//     "shows" or "has".

var (
	// aWord is a word with what stands right before it, as a "so" in "libssl.so" or
	// "provider-so" is part of a name.
	aWord = regexp.MustCompile(`(^|[^\pL\pN])([\pL\pN]+)`)
	// notProse is what a page has that is not a sentence: code, and where a link leads.
	notProse = regexp.MustCompile("(?s)```.*?```|`[^`]*`|\\]\\([^)]*\\)")
)

// saysSo are the words before a "so" that is no joining word ("the report says so"), and
// soThat those after one ("so that", "and so on").
var (
	saysSo = map[string]bool{"say": true, "says": true, "said": true, "if": true}
	soThat = map[string]bool{"that": true, "on": true}
)

// wordingProblems gives the words of the text that the tests keep out, each with a few of
// the words around it. "Get" and "Getting" with a capital are allowed, as they start a
// heading or an instruction ("Getting started").
func wordingProblems(text string) []string {
	type word struct {
		text       string
		start, end int
		inName     bool
	}
	words := []word{}
	for _, at := range aWord.FindAllStringSubmatchIndex(text, -1) {
		before := text[at[2]:at[3]]
		inName := before == "-" || before == "/" || before == "_" || before == "*" || before == "%" ||
			before == "." && at[2] > 0 && text[at[2]-1] != ' '
		inName = inName || before == "." && at[2] == 0
		words = append(words, word{text: text[at[4]:at[5]], start: at[4], end: at[5], inName: inName})
	}

	problems := []string{}
	for i, w := range words {
		previous, next := "", ""
		if i > 0 {
			previous = strings.ToLower(words[i-1].text)
		}
		if i+1 < len(words) {
			next = words[i+1].text
		}
		joins := strings.ToLower(w.text) == "so" && !saysSo[previous] && !soThat[next]
		gets := w.text == "get" || w.text == "gets" || w.text == "got" || w.text == "getting" || w.text == "gotten"
		if w.inName || !joins && !gets {
			continue
		}
		from, to := words[max(0, i-6)].start, words[min(len(words)-1, i+6)].end
		problems = append(problems, strings.Join(strings.Fields(text[from:to]), " "))
	}
	return problems
}

// TestPagesAvoidSoAndGet reads the pages of the guide and the front page.
func TestPagesAvoidSoAndGet(t *testing.T) {
	pages := append(matches(t, "docs/*.md"), matches(t, "docs/releases/*.md")...)
	for _, path := range append(pages, "../../README.md", "../../SECURITY.md") {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, problem := range wordingProblems(notProse.ReplaceAllString(string(content), " ` ")) {
			t.Errorf("%s: reword %q", path, problem)
		}
	}
}

// TestProgramAvoidsSoAndGet reads the strings of the program's code that hold a sentence, and
// the texts that it carries in files of their own.
func TestProgramAvoidsSoAndGet(t *testing.T) {
	sentences := 0
	check := func(where, text string) {
		sentences++
		for _, problem := range wordingProblems(notProse.ReplaceAllString(text, " ` ")) {
			t.Errorf("%s: reword %q", where, problem)
		}
	}

	for _, root := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || filepath.Ext(path) != ".go" || isTest(path) || notSentences[filepath.Base(path)] {
				return err
			}
			files := token.NewFileSet()
			file, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(node ast.Node) bool {
				expression, is := node.(ast.Expr)
				if !is {
					return true
				}
				text, found := stringOf(expression)
				if found && isSentence(text) {
					check(files.Position(node.Pos()).String(), text)
				}
				return !found // the parts of a joined string are not looked at again
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"../judge/policy/standard-policy.json", "../judge/policy/strict-policy.json",
		"../render/jsonreport/schema_descriptions.txt", "../render/output/overview.html"} {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		check(path, string(content))
	}
	if sentences < 1000 {
		t.Errorf("only %d sentences were found: is this test looking in the right folder?", sentences)
	}
}

// notSentences are the files whose long strings are code in another language, for a browser or
// for PowerShell.
var notSentences = map[string]bool{"html_script.go": true, "bitlocker.go": true}

// isTest says whether a file holds tests, or what only tests use.
func isTest(path string) bool { return strings.HasSuffix(path, "_test.go") }

// isSentence says whether a string is something to read: three words or more.
func isSentence(text string) bool { return len(strings.Fields(text)) >= 3 }

// stringOf gives the text of a string in the code, with the parts that are joined with "+" put
// together. A part that is not known until the program runs is shown as "…".
func stringOf(expression ast.Expr) (text string, is bool) {
	switch e := expression.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		text, err := strconv.Unquote(e.Value)
		return text, err == nil
	case *ast.ParenExpr:
		return stringOf(e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, isLeft := stringOf(e.X)
		right, isRight := stringOf(e.Y)
		if !isLeft && !isRight {
			return "", false
		}
		if !isLeft {
			left = "…"
		}
		if !isRight {
			right = "…"
		}
		return left + right, true
	}
	return "", false
}

// TestWordingProblems: what the two tests above keep out, and what they allow.
func TestWordingProblems(t *testing.T) {
	for text, want := range map[string]int{
		"None are listed, so OpenSSL uses its own.":            1,
		"So it is not ready.":                                  1,
		"It is slow, and so is the other.":                     1,
		"The client gets it, if it got an answer.":             2,
		"The scan waits, so that a slow server can answer.":    0,
		"The report says so. If so, scan it again.":            0,
		"SSH, SMTP and so on.":                                 0,
		"It is in libssl.so and /etc/ld.so.conf, or crypto-so": 0,
		"Getting started. Get the program.":                    0,
	} {
		if got := wordingProblems(text); len(got) != want {
			t.Errorf("%q: %d problems %q, want %d", text, len(got), got, want)
		}
	}
}
