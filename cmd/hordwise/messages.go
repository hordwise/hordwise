package main

// Everything Hordwise says to the person running it, apart from the
// reports, goes through the writers here (or destination.messages), which
// remove control characters: a message can quote a machine that was
// scanned. messages_test.go fails if a file writes to os.Stderr itself.

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hordwise/hordwise/internal/render/output"
	"golang.org/x/term"
)

var (
	// stderr takes errors, warnings, progress and usage text.
	stderr = output.Terminal(standard{&os.Stderr})
	// stdout takes lines that are not a report or a file's contents.
	stdout = output.Terminal(standard{&os.Stdout})
)

// asTyped gives an error's words for the terminal. A scan's errors are also kept in its report,
// where an option is in backticks (see wording.Code); messages show it as it is typed.
func asTyped(err error) string { return strings.ReplaceAll(err.Error(), "`", "") }

// complain prints an error or a warning, which is made of full sentences and ends with a
// full stop. The errors themselves have none, as Go's do not: they are often quoted
// inside other sentences.
func complain(kind, text string) { fmt.Fprintln(stderr, kind+":", withFullStop(text)) }

// spaceAboveMessage writes a blank line between the command and an error that
// ends it, if a person sees it on a screen. As above a report (reportWriter), a
// file or another program gets none.
func spaceAboveMessage() {
	if watched() {
		fmt.Fprintln(stderr)
	}
}

// startSentence gives an error's words a capital, to follow a full stop.
func startSentence(text string) string {
	first, size := utf8.DecodeRuneInString(text)
	if size == 0 || first == utf8.RuneError {
		return text
	}
	return string(unicode.ToUpper(first)) + text[size:]
}

// withFullStop ends a message with a full stop, unless it has one, or its last line is a
// command to type (indented, on a line of its own), where a full stop would be typed too.
func withFullStop(text string) string {
	last := text[strings.LastIndex(text, "\n")+1:]
	if strings.HasPrefix(last, "  ") || strings.HasSuffix(text, ".") {
		return text
	}
	return text + "."
}

// watched says whether a person can see the messages as they appear: standard
// error is a terminal. It is a variable so that tests can say that it is.
var watched = func() bool { return term.IsTerminal(int(os.Stderr.Fd())) }

// redraw writes text over the line the cursor is on, which must be on a
// terminal (see watched). Only the return to the start of the line is written
// as it is: the text is cleaned like any message.
func redraw(text string) {
	_, _ = io.WriteString(standard{&os.Stderr}, "\r")
	_, _ = io.WriteString(stderr, text)
}

// standard writes to whichever file os.Stdout or os.Stderr is at the time,
// not at start-up, so that a test can redirect them.
type standard struct{ file **os.File }

func (s standard) Write(p []byte) (int, error) { return (*s.file).Write(p) }
