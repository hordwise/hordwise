// Package nodejs puts in the report the options that running Node.js programs were given,
// for the subject of package subject/nodejs, which says what they do. The programs
// themselves are found by the disk search.
package nodejs

import (
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/nodereport"
	"github.com/dernspur/dernspur/internal/data/report/processreport"
	"github.com/dernspur/dernspur/internal/scan/host/collecting"
)

// Collector reads how Node.js programs were started. It holds nothing.
type Collector struct{}

var _ collecting.Started = Collector{}

// onlyTLS12 is the option, and what it is kept under in a process's settings. onCommandLine
// is added to it there if the command line has it.
const (
	onlyTLS12     = "--tls-max-v1.2"
	onCommandLine = " on the command line"
)

// StartSettings asks Node.js programs for their options. Of those, which can name
// files and more, only that one is kept.
func (Collector) StartSettings() []processreport.StartSetting {
	return []processreport.StartSetting{{Name: onlyTLS12, Variables: []string{processreport.NodeOptionsVariable}, Arguments: true, InContainers: true,
		UsedBy: processreport.Program.IsNode,
		Value: func(start processreport.Start) string {
			variable := processreport.NodeOptions(start.Variables[processreport.NodeOptionsVariable])
			option := versionOption(append(slices.Clone(variable), processreport.NodeArguments(start.Arguments)...))
			if option != "" && versionOption(variable) == "" {
				option += onCommandLine
			}
			return option
		}}}
}

// versionOption gives onlyTLS12 if these options leave it in force, or "".
func versionOption(options []string) string {
	only12, allows13 := false, false
	for _, option := range options {
		name, _, _ := strings.Cut(option, "=") // Node.js takes no notice of "=false"
		switch name {
		case onlyTLS12:
			only12 = true
		case "--no-tls-max-v1.2":
			only12 = false
		case "--tls-max-v1.3":
			allows13 = true
		case "--no-tls-max-v1.3":
			allows13 = false
		}
	}
	if only12 && !allows13 {
		return onlyTLS12
	}
	return ""
}

// MarkStarted puts the programs with the option in the report, each file once.
func (Collector) MarkStarted(report *machinereport.Report, started collecting.StartedPrograms) []string {
	unread := false
	add := func(container string, processes []processreport.Process) {
		for _, process := range processes {
			option, commandLine := strings.CutSuffix(process.Settings[onlyTLS12], onCommandLine)
			found := nodereport.Program{Path: process.Program, Container: container, Option: option, OnCommandLine: commandLine}
			if option != "" && !slices.Contains(report.NodePrograms, found) {
				report.NodePrograms = append(report.NodePrograms, found)
			}
			unread = unread || process.EnvironmentUnread && processreport.Program{Name: process.FileName()}.IsNode()
		}
	}
	add("", started.Processes())
	for _, container := range started.Containers {
		add(container.Name, container.Result.Processes)
	}
	if !unread {
		return nil
	}
	return []string{"`" + processreport.NodeOptionsVariable + "`"}
}
