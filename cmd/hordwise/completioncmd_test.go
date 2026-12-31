package main

import (
	"strings"
	"testing"
)

// TestCompletionHelp: every shell has a page in Hordwise's words, whose commands name
// that shell, and mistakes are errors.
func TestCompletionHelp(t *testing.T) {
	command, _, err := newRootCommand().Find([]string{"completion"})
	if err != nil || len(command.Commands()) != len(shellHelp) {
		t.Fatalf("%d shells, want %d; %v", len(command.Commands()), len(shellHelp), err)
	}
	for _, shell := range command.Commands() {
		page := runHordwise(t, "completion", shell.Name(), "--help")
		wantAll(t, shell.Name(), page, "Print the script that completes Hordwise's commands in ", "in this window only:\n",
			"  hordwise completion "+shell.Name()+" [options]\n", "leave out the short description beside each suggestion")
		wantNone(t, shell.Name(), page, "Generate", "autocompletion")
		if strings.Count(page, "hordwise completion "+shell.Name()) < 2 {
			t.Errorf("%s: the page does not say how to use its script:\n%s", shell.Name(), page)
		}
	}
	wantAll(t, "completion alone", runHordwise(t, "completion"), "Print a script for your shell.", "Print the script for PowerShell")
}
