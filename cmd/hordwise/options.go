package main

// The options that several commands have: how a report is printed and judged,
// and where results are saved.

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/render/output"
)

// hide leaves an option working but out of the help.
func hide(f *pflag.Flag) { f.Hidden = true }

// newFlags gives a command's options, listed in help in the order they are
// added.
func newFlags(command *cobra.Command) *pflag.FlagSet {
	flags := command.Flags()
	flags.SortFlags = false
	return flags
}

// printOptions say how a report is printed and judged.
type printOptions struct {
	full        bool   // --full
	formatTyped string // --format as typed, "" if not given
	format      string // the format chosen, set by check
	compact     bool
	policyFile  string
	warning     warningFlag // --warning
}

// addTo declares the options. full and formats describe --full and --format
// for this command.
func (p *printOptions) addTo(flags *pflag.FlagSet, full, formats string) {
	flags.BoolVar(&p.full, "full", false, full)
	flags.StringVar(&p.formatTyped, "format", "", formats)
	flags.BoolVar(&p.compact, "compact", false, "with --format json or cbom, print the JSON on one line")
	flags.Var(&p.warning, "warning", "the warning at the top of a text, markdown or html report: random (the default, which varies the words), fixed (always the same words), off (no warning), or a sentence of your own")
	flags.StringVar(&p.policyFile, "policy", "", "judge with this security `POLICY`: standard (the default), strict, or a file of your own (./strict for a file of that name)")
}

// check chooses the format, one of allowed, and refuses --compact where it
// would do nothing and --full where the format cannot hold it. what names the report in a mistake's message.
func (p *printOptions) check(what string, allowed []string) error {
	format, err := chooseFormat(p.formatTyped, what, allowed)
	if err != nil {
		return err
	}
	p.format = format
	if p.full && format == formatCSV {
		return errors.New("--full gives the full reports, which cannot be written as CSV. Choose another format")
	}
	if p.compact && format != formatJSON && format != formatCBOM {
		return errors.New("--compact works only with --format json or --format cbom. Add one of them")
	}
	return p.chooseWarning(format)
}

// checkScan is check for the commands that print a short summary unless the
// full report is asked for (scan, listen and host). Only a full report has the
// warning at its top, which means that --warning would do nothing to a summary.
func (p *printOptions) checkScan(what string) error {
	if err := p.check(what, scanFormats); err != nil {
		return err
	}
	if p.warning.given && !p.wanted() {
		return errors.New("--warning works only with a full report. Add --full to print one")
	}
	return nil
}

// warningFlag holds --warning's words and whether it was given, so that
// --warning="" can be refused rather than taken for "not given".
type warningFlag struct {
	words string
	given bool
}

func (w *warningFlag) String() string { return w.words }
func (w *warningFlag) Type() string   { return "WARNING" }
func (w *warningFlag) Set(s string) error {
	w.words, w.given = s, true
	return nil
}

// chooseWarning applies --warning. Its words are one of three choices, or the
// text to show; a single word that is not a choice is almost certainly a
// misspelt choice, so it is refused rather than shown at the top of every
// report.
func (p *printOptions) chooseWarning(format string) error {
	if !p.warning.given {
		return nil
	}
	if format == formatJSON || format == formatCBOM || format == formatCSV {
		return fmt.Errorf("--warning cannot be used with --format %s, which is data for another program. It works with text, markdown and html", format)
	}
	switch strings.ToLower(strings.TrimSpace(p.warning.words)) {
	case "random":
		output.SetWarning(output.WarningRandom)
	case "fixed":
		output.SetWarning(output.WarningFixed)
	case "off":
		output.SetWarning(output.WarningNone)
	default:
		words := strings.TrimSpace(p.warning.words)
		if words == "" {
			return errors.New("--warning needs random, fixed, off or your own words")
		}
		if !strings.ContainsAny(words, " \t\n") {
			return fmt.Errorf("--warning cannot be %q. Use random, fixed or off, or give a whole sentence of your own", p.warning.words)
		}
		output.SetCustomWarning(words)
	}
	return nil
}

// What scan, listen and host say of --full and --format in their help.
const (
	fullHelp   = "print the full report, not only the summary"
	formatHelp = "the report's `FORMAT`: text, json, markdown, html or cbom (any but text gives the full report)"
)

// wanted says that a scan's full report was asked for: with --full, or by
// naming a format other than text, as those hold whole reports. "--format
// text" alone changes nothing.
func (p *printOptions) wanted() bool {
	return p.full || (p.formatTyped != "" && p.format != formatText)
}

// loadPolicy gives the policy to judge with: the built-in one or the file
// named by --policy, or the standard one if none was. A file that has the name
// of a built-in policy needs its folder too ("./strict").
func (p *printOptions) loadPolicy() (*policy.Policy, error) {
	switch {
	case p.policyFile == "":
		return policy.Default(subjects), nil
	case policy.IsBuiltIn(p.policyFile):
		return policy.BuiltIn(p.policyFile, subjects), nil
	}
	loaded, err := policy.Load(p.policyFile, subjects)
	if err != nil {
		return nil, err
	}
	printPolicyWarnings(loaded)
	return loaded, nil
}

// saveOptions say where a scan's results go, and how they are labelled.
type saveOptions struct {
	path          string
	nothing       bool // --no-save
	site, machine string
}

// addTo declares the options. site and machine describe --site and --machine,
// which mean a little different things to each command.
func (s *saveOptions) addTo(flags *pflag.FlagSet, site, machine string) {
	flags.StringVar(&s.path, "save", defaultSaveFile, "add the results to this `FILE` (JSON Lines); - writes them to standard output instead")
	flags.BoolVar(&s.nothing, "no-save", false, "save nothing")
	flags.StringVar(&s.site, "site", "", site)
	flags.StringVar(&s.machine, "machine", "", machine)
}

// destination reads --save and --no-save. report says that a full report is
// to be printed, and saveTyped that --save was given.
func (s *saveOptions) destination(report, saveTyped bool) (destination, error) {
	var dest destination
	switch {
	case s.nothing && saveTyped:
		return dest, errors.New("--save and --no-save cannot be used together")
	case s.nothing:
	case s.path == "":
		return dest, errors.New("--save needs a file name, or - for standard output")
	case s.path == "none":
		// Almost certainly meant as "save nothing": a file called
		// "none" holding the results would be a surprise.
		return dest, errors.New("--save needs a file name. To save nothing, use --no-save. For a file called none, write its name as \"./none\"")
	case s.path == saveToStdout:
		dest.stdout = true
	default:
		dest.path = s.path
	}
	if report && dest.stdout {
		return dest, fmt.Errorf("--save - writes the results to standard output, and a report cannot be printed there too. Save to a file, or leave --full and --format out")
	}
	// Find a file that cannot be written now, not after a scan that may
	// take minutes.
	return dest, dest.check()
}
