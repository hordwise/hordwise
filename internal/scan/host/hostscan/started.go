package hostscan

// What running programs were started with that overrides the files read. The
// checks say which settings they want and what follows from them
// (collecting.Started); here they are asked for, and handed over.

import (
	"runtime"
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/scan/host/collecting"
	"github.com/dernspur/dernspur/internal/scan/host/containers"
	"github.com/dernspur/dernspur/internal/scan/host/problem"
	"github.com/dernspur/dernspur/internal/scan/host/running"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// startReaders are the collectors that look at how programs were started, in the order they
// are asked.
func startReaders() []collecting.Started {
	return collecting.Offering[collecting.Started](readers.All())
}

// startSettings are all the settings they want.
func startSettings() []running.StartSetting {
	settings := []running.StartSetting{}
	for _, s := range startReaders() {
		settings = append(settings, s.StartSettings()...)
	}
	return settings
}

// markStarted hands the running programs to the checks. result is nil if they
// could not be listed. It comes after recordUse, whose list of the running
// Java programs the Java finder fills.
func markStarted(report *machinereport.Report, result *running.Result) {
	known := map[string]string{} // many programs share paths, so each is looked at once
	same := func(path string) string {
		if _, ok := known[path]; !ok {
			known[path] = samePath(path)
		}
		return known[path]
	}
	inContainers := startedContainers(report)
	missed := []string{}
	for _, s := range startReaders() {
		missed = append(missed, s.MarkStarted(report, collecting.StartedPrograms{Result: result, System: runtime.GOOS, Same: same, Containers: inContainers})...)
	}
	noteSettingsUnread(report, result, missed)
}

// startedContainers reads the programs of the running containers, for the
// settings that are wanted there too. It finds none without root, or on a
// system other than Linux.
func startedContainers(report *machinereport.Report) []collecting.StartedContainer {
	wanted := slices.DeleteFunc(startSettings(), func(s running.StartSetting) bool { return !s.InContainers })
	if runtime.GOOS != "linux" || len(wanted) == 0 {
		return nil
	}
	found := []collecting.StartedContainer{}
	files := &containers.Matcher{}
	for _, container := range containers.FindRunning() {
		result, err := running.ReadContainer(container.Pid, wanted)
		if err != nil {
			report.Problems = append(report.Problems, problem.CouldNot("read the settings that the programs of "+container.Name+" were started with", err))
			found = append(found, collecting.StartedContainer{Name: container.Name, Root: container.Root, Layer: container.Layer, Unread: true,
				Is: func(string, string) bool { return false }})
			continue
		}
		found = append(found, collecting.StartedContainer{Name: container.Name, Root: container.Root, Layer: container.Layer, Result: result,
			Is: func(program, path string) bool { return files.Same(container.Root, program, path) }})
	}
	return found
}

// namesUnread names the programs that could not be read, in brackets, or gives "" if
// the system does not name them. A long list is cut short.
func namesUnread(result *running.Result) string {
	const most = 5
	names := slices.Clone(result.Refused)
	for _, process := range result.Processes {
		if process.EnvironmentUnread && process.FileName() != "" {
			names = append(names, process.FileName())
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) == 0 {
		return ""
	}
	if len(names) > most {
		names = append(names[:most:most], wording.Count(len(names)-most, "other"))
	}
	return " (" + wording.List(names) + ")"
}

// noteSettingsUnread says, once, that some programs' settings may have been
// missed. what names them, for the software this machine has: a program, or a variable
// (in backticks) that many programs read.
func noteSettingsUnread(report *machinereport.Report, result *running.Result, what []string) {
	if result == nil || len(what) == 0 {
		return
	}
	why, advice := "", ""
	switch {
	case !report.Machine.Administrator.IsYes():
		why, advice = "Dernspur was not run as "+problem.Administrator(), " To include them, run Dernspur as "+problem.Administrator()+"."
	case result.Hidden > 0 || slices.ContainsFunc(result.Processes, func(p running.Process) bool { return p.EnvironmentUnread }):
		why = "Dernspur could not read some running programs" + namesUnread(result)
	default:
		return
	}
	programs, variables := []string{}, []string{}
	for _, name := range what {
		if strings.HasPrefix(name, "`") {
			variables = append(variables, name)
		} else {
			programs = append(programs, name)
		}
	}
	variable := "the variables "
	if len(variables) == 1 {
		variable = "the variable "
	}
	text := why + ", which means that it may have missed "
	switch {
	case len(programs) == 0:
		text += variable + wording.List(variables) + " of running programs."
	case len(variables) == 0:
		text += "settings that these programs were started with: " + wording.List(programs) + "."
	default:
		text += "settings that these programs were started with: " + wording.List(programs) + ". It may also have missed " + variable + wording.List(variables) + "."
	}
	report.Problems = append(report.Problems, text+advice)
}
