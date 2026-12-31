package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Messages go through the cleaning writers in messages.go. A file that used
// os.Stderr itself would send a scanned machine's control codes on to the
// terminal.
func TestMessagesAreCleaned(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no source files found", err)
	}
	for _, file := range files {
		if file == "messages.go" || strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(source), "os.Stderr") {
			t.Errorf("%s writes to os.Stderr: use stderr (messages.go)", file)
		}
	}
}

// TestErrorsHaveNoBackticks: a report puts an option in backticks, which only look like
// something to type in a message on the terminal.
func TestErrorsHaveNoBackticks(t *testing.T) {
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("HELLO THERE\r\n"))
			defer conn.Close() // stays open until the test ends
		}
	}()

	printed := errorOutput(t, func() { _ = run([]string{server.Addr().String(), "--no-save"}) })
	if !strings.Contains(printed, "Use --protocol to name the protocol, such as smtp.") || strings.Contains(printed, "`") {
		t.Errorf("printed %q", printed)
	}
}

// TestWithFullStop: every message ends with one full stop, except after a command on a
// line of its own.
func TestWithFullStop(t *testing.T) {
	for text, want := range map[string]string{
		"it failed":                              "it failed.",
		"it failed. Try again in a few minutes.": "it failed. Try again in a few minutes.",
		"run this:\n  hordwise host":             "run this:\n  hordwise host",
	} {
		if got := withFullStop(text); got != want {
			t.Errorf("%q became %q, want %q", text, got, want)
		}
	}
}

// typedLast finds a message whose last word is to be typed: an option, or a word in
// capitals that stands for a value. The full stop after it would look like part of it.
// (In quotes it is plain where it ends.)
var typedLast = regexp.MustCompile("(?:^|[\\s`(])(?:--?[a-z][a-z-]*|[A-Z]{4,})=?`?$|\\.$|\\bexample\\.com[ :][0-9]+$")

// TestMessagesEndInAWord reads the errors in the source, so that a new one is worded for
// the full stop that complain puts after it.
func TestMessagesEndInAWord(t *testing.T) {
	folders := []string{".", "../../internal/data/results", "../../internal/judge/policy", "../../internal/scan/scanner", "../../internal/util/textfile"}
	seen := 0
	for _, folder := range folders {
		files, err := filepath.Glob(filepath.Join(folder, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(parsed, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok || len(call.Args) == 0 {
					return true
				}
				made, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (made.Sel.Name != "Errorf" && made.Sel.Name != "New") {
					return true
				}
				seen++
				if text := lastWords(call.Args[0]); typedLast.MatchString(text) && !strings.Contains(text, "\n  ") {
					t.Errorf("%s: a message must not end like this, as a full stop follows it: %q", file, text)
				}
				return true
			})
		}
	}
	if seen < 100 {
		t.Errorf("only %d errors were found", seen)
	}
}

// lastWords gives the last piece of a text made of string literals joined with +.
func lastWords(text ast.Expr) string {
	switch text := text.(type) {
	case *ast.BinaryExpr:
		return lastWords(text.Y)
	case *ast.BasicLit:
		words, _ := strconv.Unquote(text.Value)
		return words
	}
	return ""
}

// TestCannotAddResults: the message says why, then how to go on, and does not send the
// reader to the help, as the command was typed correctly.
func TestCannotAddResults(t *testing.T) {
	folder := t.TempDir()
	utf16 := filepath.Join(folder, "u16.jsonl")
	if err := os.WriteFile(utf16, []byte{0xFF, 0xFE, '{', 0, '}', 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(folder, "none", "r.jsonl")
	const wayOut = " with --save FILE, or use --no-save to save nothing.\n"
	for path, want := range map[string][]string{
		utf16: {"error: could not add the results to " + utf16 + ". The file is UTF-16 text, which Windows PowerShell makes when you redirect using \">\", while Hordwise only writes UTF-8 text. " +
			"Hordwise can still read this file, but new results need to be sent to a different file. Name it" + wayOut},
		missing: {"error: could not add the results to " + missing + " (", "). Name a different file" + wayOut},
	} {
		code := 0
		printed := errorOutput(t, func() { code = run([]string{"127.0.0.1", "1", "--save", path}) })
		if code != 1 || !strings.HasPrefix(printed, want[0]) || !strings.HasSuffix(printed, want[len(want)-1]) {
			t.Errorf("exit code %d, printed %q, want %q", code, printed, want)
		}
	}
}

// TestSpaceAboveAnError: on the screen, a blank line comes between the command
// and the error that ends it, for a mistake, a failure and a scan that failed.
func TestSpaceAboveAnError(t *testing.T) {
	madeUpScans(t)
	t.Chdir(t.TempDir())
	list := listOf(t, "bad.example 443", "web.example 443")
	old := watched
	defer func() { watched = old }()
	for _, person := range []bool{true, false} {
		watched = func() bool { return person }
		for _, args := range [][]string{{"--nonsense"}, {"hots"}, {"help", "hots"}, {"host", "extra"}, {"web.example", "443", "--compact"},
			{"report", "missing.jsonl"}, {"bad.example", "443", "--no-save"}} {
			o := runAll(t, args...)
			if o.code == 0 || strings.HasPrefix(o.message, "\nerror: ") != person || !person && !strings.HasPrefix(o.message, "error: ") {
				t.Errorf("a person watching %v, %q: exit code %d, %.100q", person, args, o.code, o.message)
			}
		}
		if o := runAll(t, "scan", "--targets", list, "--no-save"); strings.Contains(o.message, "\n\nerror: could not scan") {
			t.Errorf("a list has a line for each: %.200q", o.message)
		}
	}
}
