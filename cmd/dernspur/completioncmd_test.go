package main

import (
	"strings"
	"testing"
)

// TestCompletionHelp: every shell has a page in Dernspur's words, whose commands name
// that shell, and mistakes are errors.
func TestCompletionHelp(t *testing.T) {
	command, _, err := newRootCommand().Find([]string{"completion"})
	if err != nil || len(command.Commands()) != len(shellHelp) {
		t.Fatalf("%d shells, want %d; %v", len(command.Commands()), len(shellHelp), err)
	}
	for _, shell := range command.Commands() {
		page := runDernspur(t, "completion", shell.Name(), "--help")
		wantAll(t, shell.Name(), page, "Print the script that completes Dernspur's commands in ", "in this window only:\n",
			"  dernspur completion "+shell.Name()+" [options]\n", "leave out the short description beside each suggestion")
		wantNone(t, shell.Name(), page, "Generate", "autocompletion")
		if strings.Count(page, "dernspur completion "+shell.Name()) < 2 {
			t.Errorf("%s: the page does not say how to use its script:\n%s", shell.Name(), page)
		}
	}
	wantAll(t, "completion alone", runDernspur(t, "completion"), "Print a script for your shell.", "Print the script for PowerShell")
}
