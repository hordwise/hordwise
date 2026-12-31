package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// Every help page has Hordwise's words, and none of the libraries' own.
func TestHelpPagesWording(t *testing.T) {
	var check func(*cobra.Command)
	check = func(command *cobra.Command) {
		var page bytes.Buffer
		command.Root().SetOut(&page)
		if err := command.Help(); err != nil {
			t.Fatal(err)
		}
		text := page.String()
		for _, word := range []string{"Flags", "[flags]", "true|false", "[command]", "Available", "Aliases", " int ", " string ", " duration ", "  help for "} {
			if strings.Contains(text, word) {
				t.Errorf("%s: the help says %q:\n%s", command.CommandPath(), word, text)
			}
		}
		if !strings.Contains(text, "\nOptions:\n") || !strings.Contains(text, "  -h, --help") || !strings.Contains(text, "  show this help") {
			t.Errorf("%s: no options, or no --help:\n%s", command.CommandPath(), text)
		}
		if command.HasAvailableSubCommands() && (!strings.Contains(text, "\nCommands:\n") ||
			!strings.Contains(text, "\n  "+command.CommandPath()+" COMMAND\n") ||
			!strings.Contains(text, "\nFor more about a command, run: "+command.CommandPath()+" COMMAND --help\n")) {
			t.Errorf("%s: the commands under it are not explained:\n%s", command.CommandPath(), text)
		}
		for _, under := range command.Commands() {
			if !under.Hidden {
				check(under)
			}
		}
	}
	check(newRootCommand())
}

// Every way to ask for help has a blank line above the page on the screen, and
// none in a file.
func TestSpaceAboveTheHelp(t *testing.T) {
	for _, screen := range []bool{true, false} {
		atScreen(t, screen)
		for _, args := range [][]string{{}, {"--help"}, {"help"}, {"help", "scan"}, {"host", "--help"}, {"policy", "write", "--help"}} {
			o := runAll(t, args...)
			if o.code != 0 || strings.HasPrefix(o.out, "\n") != screen || strings.HasPrefix(o.out, "\n\n") || !strings.Contains(o.out, "\nUsage:\n") {
				t.Errorf("screen %v, %q: exit code %d, %.80q", screen, args, o.code, o.out)
			}
		}
	}
}
