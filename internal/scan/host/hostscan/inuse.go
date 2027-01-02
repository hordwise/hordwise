package hostscan

// This file records which programs were using the files the scan found
// (recordUse, from the programs running when the scan was made, see
// host/running). From that, judge/readiness marks which parts of the
// readiness summary are in use (ApplyUse, which needs only the report).
//
// Only parts that are a file or folder can be marked: a library, a Go
// program, a Java installation, the SSH server. Each is "listening" (a program using it
// accepts connections from other machines), "running" (a program using it
// is running), "linked" (nothing using it is running, but programs on the
// disk need it: a stopped service, a nightly job, a tool; see package
// linking) or "not seen". An SSH server that is not running is "set to start" or
// "switched off". Parts that are settings (.NET) are left unmarked, and always count.
//
// "Not seen" lowers a part's weight only when the whole picture was seen
// (as root or administrator) and something else for the same protocol is
// in use; Overall (package judge/readiness) applies that. "Linked" counts as in use:
// the programs can be started at any time.

import (
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/javareport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/libraries"
	"github.com/hordwise/hordwise/internal/scan/host/libfiles"
	"github.com/hordwise/hordwise/internal/scan/host/problem"
	"github.com/hordwise/hordwise/internal/scan/host/running"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// collectRunning reads the running programs. It returns nil if they could
// not be read. probing says whether the scan was asked to check the listening
// services too, which cannot be done without them.
func collectRunning(report *machinereport.Report, probing bool) *running.Result {
	result, err := running.Read(startSettings())
	if err != nil {
		what := problem.CouldNot("check which programs are running", err)
		if errors.Is(err, running.ErrNotSupported) { // only macOS, of the systems Hordwise is built for
			what = "Hordwise cannot yet check which programs are running on macOS"
			if probing {
				what += ", or the services that they provide, apart from Screen Sharing"
			}
		}
		report.Problems = append(report.Problems, what+". All the software found therefore counts towards the PQ readiness answer.")
		return nil
	}
	noteProgramsGone(report, &result)
	return &result
}

// noteProgramsGone says which running programs no longer have the file they were
// started from: what is built into them cannot be read.
func noteProgramsGone(report *machinereport.Report, result *running.Result) {
	names := []string{}
	for _, process := range result.Processes {
		if name := process.FileName(); process.ProgramGone && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	files, were, those := "The program file of ", " was", "that file"
	if len(names) > 1 {
		files, were, those = "The program files of ", " were", "those files"
	}
	report.Problems = append(report.Problems, files+wording.List(names)+were+" deleted or replaced after "+
		map[bool]string{true: "they", false: "it"}[len(names) > 1]+" started. Hordwise could not read "+those+
		", which means that this report may leave out cryptography that is built into "+map[bool]string{true: "them", false: "it"}[len(names) > 1]+".")
}

// samePath puts a path in a form that can be compared: links followed,
// and on Windows in lower case.
func samePath(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
	}
	return path
}

// watchedFile is a file to look for among the files programs use; folder
// means any file in it counts (a Java installation).
type watchedFile struct {
	path   string
	folder bool
}

// watchedFiles are the files of the report that programs can be seen to
// use. It takes all of them, not only those today's rules count, so that a
// later rule finds what it needs in a saved result.
func watchedFiles(report *machinereport.Report) []watchedFile {
	files := []watchedFile{}
	add := func(path string, folder bool) {
		if path != "" {
			files = append(files, watchedFile{path, folder})
		}
	}
	for _, reader := range readers.Finders {
		if files, ok := reader.Collector.(collecting.Filed); ok {
			for _, path := range files.Files(report) {
				add(path, false)
			}
		}
		if folders, ok := reader.Collector.(collecting.Folders); ok { // any file in one counts (a Java installation)
			for _, path := range folders.Folders(report) {
				add(path, true)
			}
		}
	}
	for _, watched := range collecting.Offering[collecting.Watched](readers.Parts) { // SChannel's DLL
		for _, path := range watched.WatchedFiles(report) {
			add(path, false)
		}
	}
	return files
}

// recordUse fills in report.Running and the use of each watched file.
func recordUse(report *machinereport.Report, files []watchedFile, result running.Result) {
	info := &machinereport.RunningPrograms{
		Seen:      len(result.Processes),
		Hidden:    result.Hidden,
		Protected: result.Protected,

		DebugPrivilegeOff: result.DebugPrivilegeOff,

		Containers: result.Containers,
		Complete:   report.Machine.Administrator.IsYes() && result.Hidden == 0,
		Replaced:   []machinereport.ReplacedLibrary{},

		JavaPrograms: []javareport.Program{}, // the Java finder's (markStarted)
	}
	report.Running = info

	// Who uses each file. Many processes share paths, so each path is
	// looked at once.
	known := map[string]string{}
	same := func(path string) string {
		if _, ok := known[path]; !ok {
			known[path] = samePath(path)
		}
		return known[path]
	}
	users := map[string]*usage{}
	replaced := map[string]*usage{} // old copies still loaded
	copies := map[string]string{}   // where each old copy can be read, if anywhere
	record := func(m map[string]*usage, key, program string, process running.Process) {
		if m[key] == nil {
			m[key] = newUsage()
		}
		m[key].add(program, process.Ports, process.UDPPorts)
	}
	for _, process := range result.Processes {
		name := process.Called()
		for _, file := range append([]string{process.Program}, process.Files...) {
			record(users, same(file), name, process)
		}
		for _, file := range process.Replaced {
			if libfiles.MatchesName(filepath.Base(file)) {
				record(replaced, file, name, process)
				if readFrom, ok := process.ReplacedCopies[file]; ok && copies[file] == "" {
					copies[file] = readFrom
				}
			}
		}
	}

	for program, process := range onDemand(report, result.Processes) { // ondemand.go
		if users[same(program)] == nil {
			record(users, same(program), filepath.Base(process.Program), process)
		}
	}

	paths := []string{}
	for path := range replaced {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		u := replaced[path]
		old := machinereport.ReplacedLibrary{Path: path, Programs: u.Programs(), Ports: u.Ports(), UDPPorts: u.UDPPorts(), ProgramPorts: u.ByProgram()}
		// The running copy may be older than the one now on disk, so it
		// is read where that is still possible.
		if readFrom := copies[path]; readFrom != "" {
			if found, ok, err := libfiles.IdentifyRunning(path, readFrom); err == nil && ok {
				old.Name, old.Version, old.LibraryEvidence = found.Name, found.Version, libraries.EvidenceOf(found)
			}
		}
		info.Replaced = append(info.Replaced, old)
	}

	if report.ReadinessFacts == nil {
		report.ReadinessFacts = &machinereport.ReadinessFacts{}
	}
	report.ReadinessFacts.Files = []machinereport.FileUse{}
	done := map[string]bool{}
	for _, file := range files {
		if done[file.path] {
			continue
		}
		done[file.path] = true
		wanted := same(file.path)
		total := newUsage()
		for path, u := range users {
			if path == wanted || (file.folder && strings.HasPrefix(path, wanted+string(filepath.Separator))) {
				total.merge(u)
			}
		}
		if len(total.Programs()) > 0 {
			report.ReadinessFacts.Files = append(report.ReadinessFacts.Files,
				machinereport.FileUse{Path: file.path, Programs: total.Programs(), Ports: total.Ports(), UDPPorts: total.UDPPorts(), ProgramPorts: total.ByProgram()})
		}
	}
}
