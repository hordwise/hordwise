package collecting

// How the running programs were started, for the collectors that it matters to.

import (
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/processreport"
)

// Started is implemented by a collector for which it matters how running programs were started: a variable in the
// environment, or an option, can override the files on the disk.
type Started interface {
	// StartSettings are the settings it wants to know. Nothing else is read
	// from an environment or kept of a command line.
	StartSettings() []processreport.StartSetting

	// MarkStarted puts what the running programs were started with in the
	// report. It is called once, after everything has been collected. It
	// returns what a reader should be told may have been missed if not every
	// program could be read ("`OPENSSL_CONF`"); nothing if that does not
	// matter on this machine, or the report says it already.
	MarkStarted(report *machinereport.Report, started StartedPrograms) []string
}

// StartedPrograms are the running programs, for Started.
type StartedPrograms struct {
	// Result is nil if the running programs could not be listed.
	Result *processreport.Result
	// System is the operating system scanned, as Go calls it ("linux").
	System string
	// Same puts a path in a form that can be compared with another's: links
	// followed and, on Windows, in lower case.
	Same func(path string) string
	// Containers are the running containers, with the settings that have
	// InContainers. Nothing is there unless a setting has it.
	Containers []StartedContainer
}

// StartedContainer is a running container and its programs.
type StartedContainer struct {
	Name   string // "Docker container web"
	Root   string // the folder its files are seen under
	Layer  string // the folder with what it has written itself, "" if not known
	Result processreport.Result

	// Unread is true if its programs could not be read: Result is then empty.
	Unread bool

	// Is says whether a program of it, by its path in the container, is the
	// file at a path on this machine.
	Is func(program, path string) bool
}

// Processes are the running programs, none if they could not be listed.
func (s StartedPrograms) Processes() []processreport.Process {
	if s.Result == nil {
		return nil
	}
	return s.Result.Processes
}
