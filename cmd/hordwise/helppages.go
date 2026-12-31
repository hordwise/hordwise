package main

// The help pages: Cobra's own, in Hordwise's words.

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// secondUsage is the annotation of a command that can be run in two ways: what
// follows its name in the second.
const secondUsage = "second usage"

// valueNames are what help pages call the values of options, where the option library
// would give a programmer's word: by the option's name, or by its type.
var valueNames = map[string]string{
	"protocol": "PROTOCOL", "redirect-check": "WHEN", "quic-check": "WHEN",
	"int": "NUMBER", "duration": "TIME",
}

// wordHelpPages puts the help pages of root and every command under it into
// Hordwise's words. Call it when all commands have been added.
func wordHelpPages(root *cobra.Command) {
	cobra.AddTemplateFunc("optionLines", optionLines)
	cobra.AddTemplateFunc("usageLine", func(c *cobra.Command) string {
		line := strings.Replace(c.UseLine(), "[flags]", "[options]", 1)
		if other := c.Annotations[secondUsage]; other != "" {
			line += "\n  " + c.CommandPath() + " " + other + " [options]"
		}
		return line
	})
	// Commands under root take its template. TestHelpPagesWording fails if a new
	// version of Cobra has other words than these.
	root.SetUsageTemplate(strings.NewReplacer(
		"{{.UseLine}}", "{{usageLine .}}",
		"{{.CommandPath}} [command]{{end}}", "{{.CommandPath}} COMMAND{{end}}",
		"Available Commands:", "Commands:",
		"{{if gt (len .Aliases) 0}}", "{{if false}}", // another spelling needs no explaining
		"Flags:\n{{.LocalFlags.FlagUsages |", "Options:\n{{optionLines .LocalFlags |",
		"Global Flags:\n{{.InheritedFlags.FlagUsages |", "Options of every command:\n{{optionLines .InheritedFlags |",
		`Use "{{.CommandPath}} [command] --help" for more information about a command.`, "For more about a command, run: {{.CommandPath}} COMMAND --help",
	).Replace(root.UsageTemplate()))

	// Cobra adds these two only when a command runs, unless they are there.
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	for _, command := range root.Commands() {
		switch command.Name() {
		case "help":
			command.Use = "help COMMAND"
			command.Short = "Show the help of a command"
			command.Long = ""
			command.DisableFlagsInUseLine = true
			command.Run, command.RunE = nil, showHelpOf
		case "completion":
			wordCompletion(command)
		}
	}
	wordHelpOption(root)

	// On the screen, a blank line comes between the command and the help, as
	// above a report (reportWriter). The commands under root take this from it.
	page := root.HelpFunc()
	root.SetHelpFunc(func(command *cobra.Command, args []string) {
		if onScreen() {
			fmt.Fprintln(command.OutOrStdout())
		}
		page(command, args)
	})
}

// wordHelpOption describes --help for a command and all under it.
func wordHelpOption(command *cobra.Command) {
	command.InitDefaultHelpFlag()
	command.Flags().Lookup("help").Usage = "show this help"
	for _, under := range command.Commands() {
		wordHelpOption(under)
	}
}

// showHelpOf is "hordwise help COMMAND". Cobra's own shows the main page for a
// command that does not exist, as the root takes any words (a host and a port).
func showHelpOf(help *cobra.Command, args []string) error {
	command, rest, err := help.Root().Find(args)
	if err != nil || len(rest) > 0 {
		return fmt.Errorf("there is no command %q", strings.Join(args, " "))
	}
	return command.Help()
}

// optionLines lists options for a help page, wrapped to fit a terminal.
func optionLines(options *pflag.FlagSet) string {
	shown := pflag.NewFlagSet("", pflag.ContinueOnError)
	shown.SortFlags = options.SortFlags
	options.VisitAll(func(option *pflag.Flag) {
		line := *option
		if line.Value.Type() == "bool" {
			line.Value = onOff{line.Value}
		} else if name := cmp.Or(valueNames[line.Name], valueNames[line.Value.Type()]); name != "" {
			line.Value = named{line.Value, name}
		}
		shown.AddFlag(&line)
	})
	return shown.FlagUsagesWrapped(100)
}

// named is an option whose value a help page calls by this name.
type named struct {
	pflag.Value
	name string
}

func (n named) Type() string { return n.name }

// onOff is a yes-or-no option as a help page shows it. The option library writes
// "[=true|false]" after every option of type "bool", which nobody needs to type.
type onOff struct{ pflag.Value }

func (onOff) Type() string     { return "boolfunc" } // the library's other name for one
func (onOff) IsBoolFlag() bool { return true }

// helpFor is the command whose help is worth reading after a mistake: the main page
// for a mistake in "hordwise help".
func helpFor(command *cobra.Command) *cobra.Command {
	if command.Name() == "help" {
		return command.Root()
	}
	return command
}
