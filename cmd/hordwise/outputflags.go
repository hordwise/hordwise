package main

// Where a scan's results go. Every scan adds its results to a results file
// (hordwise.jsonl in the current folder unless --save says otherwise), and
// prints either a short summary or, with --format, the full report. The
// results file is the main output; the report is one way of reading it.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/render/output"
	"github.com/hordwise/hordwise/internal/util/privatefile"
)

// The results file used when --save is not given, and the value of --save
// that means standard output.
const (
	defaultSaveFile = "hordwise.jsonl"
	saveToStdout    = "-"
)

// destination is where a scan's records go: a results file, standard
// output (as JSON Lines) or nowhere.
type destination struct {
	path   string // the results file, if there is one
	stdout bool   // records go to standard output
}

// check finds a results file that cannot be written now, not after a scan
// that may take minutes. The message offers the two ways out.
func (d destination) check() error {
	if d.path == "" {
		return nil
	}
	if err := results.CheckWritable(d.path); err != nil {
		return failure{errors.New(d.cannotAdd(err) + " with --save FILE, or use --no-save to save nothing")}
	}
	return nil
}

// cannotAdd says that results cannot be added to the results file, and why. It ends in
// the middle of a sentence, for check to say how to name another file.
func (d destination) cannotAdd(err error) string {
	text := fmt.Sprintf("could not add the results to %s", d.name())
	var unsuitable results.Unsuitable
	if errors.As(err, &unsuitable) {
		return text + ". " + unsuitable.Error() + ". Name it"
	}
	// The system's reason, without the path, which has just been said.
	var system *os.PathError
	if errors.As(err, &system) {
		err = system.Err
	}
	return fmt.Sprintf("%s (%v). Name a different file", text, err)
}

// save adds a record to the results file, or writes it to standard output.
// A failure is reported straight away, because results would otherwise be
// lost.
func (d destination) save(record results.Record) error {
	var err error
	switch {
	case d.stdout:
		err = results.WriteLine(os.Stdout, record)
	case d.path != "":
		err = results.Append(d.path, record)
	}
	if err != nil {
		complain("error", fmt.Sprintf("could not save the results to %s (%v)", d.name(), err))
	}
	return err
}

// name says where the records go, for messages.
func (d destination) name() string {
	if d.stdout {
		return "standard output"
	}
	return d.path
}

// messages is where the summary and the notes about the scan go: standard
// output, except when the results themselves use it.
func (d destination) messages() io.Writer {
	if d.stdout {
		return stderr
	}
	return stdout
}

// spaceAbove writes a blank line between the command and the summary of its one
// scan, if a person sees it on a screen.
func (d destination) spaceAbove() {
	if d.stdout && watched() || !d.stdout && onScreen() {
		fmt.Fprintln(d.messages())
	}
}

// briefLine is one line about a scan: its name and the verdicts, for a
// list of many.
func briefLine(name string, b output.Brief) string {
	what := name
	if b.Protocol != "" {
		what += ", " + b.Service()
	}
	return fmt.Sprintf("%s: key establishment \"%s\", PQ readiness \"%s\"", what, b.KeyEstablishment.State, b.Status.State)
}

// writeBrief writes the summary of one scan: its name, and the summary lines
// of its report in full.
func writeBrief(w io.Writer, name string, b output.Brief) {
	what := name
	if b.Protocol != "" {
		what += ", " + b.Heading()
	}
	fmt.Fprintln(w, what)
	width := len("Key establishment:") // the longest label
	line := func(label, value string) {
		fmt.Fprintf(w, "  %-*s %s\n", width, label+":", value)
	}
	line("Key establishment", b.KeyEstablishment.String())
	if b.Authentication.State != "" {
		line(judgement.AuthenticationLabel, b.Authentication.String())
	}
	line(judgement.StatusLabel, b.Status.String())
	if b.NotTrusted != "" {
		line("Not trusted", b.NotTrusted)
	}
}

// afterScan tells the reader where the results are and how to read them.
// one is the name that --name takes for the single result of the scan, or
// "" when there were several results (or none). site is --site, if given.
// full says that the full report has been printed already.
func (d destination) afterScan(w io.Writer, saved int, one, site string, full bool) {
	if saved == 0 {
		return
	}
	switch {
	case d.stdout:
		return
	case d.path == "":
		if full {
			return // there is nothing more to read, and nowhere to read it
		}
		fmt.Fprintln(w, "\nNothing was saved (--no-save). To see the full report, scan again with --full.")
		return
	}
	read := command() + " report"
	if d.path != defaultSaveFile {
		read += " " + quoted(d.path)
	}
	// A results file that was there before may be root's, so that reading it
	// needs sudo or doas again.
	if elevation := privatefile.ElevationFor(d.path); elevation != "" {
		read = elevation + " " + read
	}
	if site != "" {
		read += " --site " + quoted(site)
	}
	// Named even when it is the only result: the file keeps growing.
	what := "To compare them as text"
	if one != "" {
		read += " --name " + quoted(one)
		what = "To read the full report as text"
	}
	fmt.Fprintf(w, "\nSaved to %s. %s:\n  %s\nor, as a web page:\n  %s --format html\n", d.path, what, read, read)
}

// afterFailures says where a scan's failures were saved, when no target gave a
// result: there is no report to read or to warn about.
func (d destination) afterFailures(w io.Writer, failed int) {
	switch {
	case d.path == "":
	case failed == 1:
		fmt.Fprintf(w, "\nThe failure was saved to %s.\n", d.path)
	default:
		fmt.Fprintf(w, "\nThe %d failures were saved to %s.\n", failed, d.path)
	}
}

// command is how to run Hordwise again, as it was run this time, so that a
// hint can be copied: a downloaded file is "./hordwise-linux-amd64", say.
func command() string {
	name := os.Args[0]
	if name == "" {
		return "hordwise"
	}
	// PowerShell gives the whole path of a program in the current folder.
	if folder, err := os.Getwd(); err == nil && filepath.Dir(name) == folder {
		name = "." + string(filepath.Separator) + filepath.Base(name)
	}
	return quoted(name)
}

// quoted puts quotation marks around a word of a command that a shell would
// otherwise read as more than a word: one with a space or another character
// that means something to it ("R&D", or "[::1]:443" to zsh).
func quoted(word string) string { return quotedFor(word, runtime.GOOS == "windows") }

// quotedFor is quoted for the shells of Windows, or of any other system.
//
// Double quotation marks suit every shell, but some characters keep their meaning
// inside them: $ and ` everywhere, and \ and ! in Unix shells. Those words are put in
// single ones, in which nothing has a meaning but the mark itself. Unix shells need it
// outside ('it'\”s') and PowerShell twice ('it”s'). PowerShell also takes the curly
// marks of a word processor for the straight ones.
func quotedFor(word string, windows bool) string {
	const curlySingle, curlyDouble = "\u2018\u2019\u201a\u201b", "\u201c\u201d\u201e"
	if windows {
		if strings.ContainsAny(word, "$`\""+curlyDouble) {
			var out strings.Builder
			for _, r := range word {
				out.WriteRune(r)
				if strings.ContainsRune("'"+curlySingle, r) {
					out.WriteRune(r)
				}
			}
			return "'" + out.String() + "'"
		}
	} else if strings.ContainsAny(word, "$`\"\\!") {
		return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
	}
	if word == "" || strings.ContainsAny(word, " &|;<>()[]{}*?!#'^,"+curlySingle) || strings.ContainsFunc(word, unicode.IsSpace) {
		return `"` + word + `"`
	}
	return word
}
