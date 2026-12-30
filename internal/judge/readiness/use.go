package readiness

// This file marks which parts of the readiness summary are in use, from
// what the scan recorded in the report (package hostscan, inuse.go, which
// explains what each mark means).

import (
	"slices"
	"sort"
	"strings"

	"github.com/dernspur/dernspur/internal/data/catalogue"
	"github.com/dernspur/dernspur/internal/data/containerpaths"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/subject"
)

// containerStorage are the folders holding container images. A file there
// can be in use inside a container, which is not looked into.
var containerStorage = []string{"/var/lib/docker/", "/var/lib/containers/", "/var/lib/containerd/",
	"/var/lib/lxc/", "/var/lib/lxd/", "/var/snap/", `\programdata\docker\`,
	"/var/lib/incus/", "/run/dernspur-mount-", "/.local/share/containers/", "/var/lib/rancher/", "/.local/share/docker/"}

// ApplyUse sets each part's Use and the programs using it, and returns the parts with one
// added for each old library copy still running. Where the programs were
// not read, nothing is marked.
func ApplyUse(subjects subject.Set, report *machinereport.Report, parts []subject.StackPart) []machinereport.PQPart {
	if report.Running == nil {
		return reportParts(parts)
	}
	users := map[string]machinereport.FileUse{}
	if report.ReadinessFacts != nil {
		for _, file := range report.ReadinessFacts.Files {
			users[file.Path] = file
		}
	}
	for i := range parts {
		part := &parts[i]
		if part.File == "" {
			continue
		}
		total, used := users[part.File]
		switch {
		case used && total.Listening():
			part.Use = machinereport.UseListening
			part.SetUsers(total)
		case used:
			part.Use = machinereport.UseRunning
			part.SetUsers(total)
		case len(linkedBy(report, part.File)) > 0:
			part.Use = machinereport.UseLinked
			part.Programs = namesOf(linkedBy(report, part.File))
		case part.Idle != "":
			if part.Idle != subject.IdleNotKnown {
				part.Use = part.Idle
			}
		default:
			lower := strings.ToLower(part.File)
			inStorage := func(folder string) bool { return strings.Contains(lower, folder) }
			// Top knows the layers in a folder of any other name.
			if containerpaths.Top(part.File) == "" && !slices.ContainsFunc(containerStorage, inStorage) {
				part.Use = machinereport.UseNotSeen
			}
		}
	}
	return append(reportParts(parts), replacedParts(subjects, report.Running.Replaced)...)
}

// replacedParts are the parts for old copies of TLS and SSH libraries
// still running: each is a part of its own.
func replacedParts(subjects subject.Set, replaced []machinereport.ReplacedLibrary) []machinereport.PQPart {
	old := []machinereport.PQPart{}
	for _, was := range replaced {
		for _, finder := range subjects.Finders {
			replacing, ok := finder.(subject.Replacing)
			if !ok {
				continue
			}
			name, protocol, known := replacing.ReplacedStack(softwarereport.FileName(was.Path))
			if !known {
				continue
			}
			part := machinereport.PQPart{Protocol: protocol, What: was.Title(name), Path: was.Path, OldCopy: true,
				PostQuantum: machinereport.ReadyUnknown, Why: "programs are still running an old copy that could not be read, as its file has been replaced. To check the new file, restart those programs and scan again",
				Use: machinereport.UseRunning, Name: name}
			use := machinereport.FileUse{Programs: was.Programs, Ports: was.Ports, UDPPorts: was.UDPPorts, ProgramPorts: was.ProgramPorts}
			part.SetUsers(use)
			if was.Name != "" && (was.Version != "" || catalogue.ByFile(was.Name)) {
				part.Name, part.Version = was.Name, was.Version
				if slices.Contains(was.Capabilities, catalogue.MLKEM) {
					part.Ready("programs are still running this copy, which supports ML-KEM, but its file has been replaced. To check the new file, restart those programs and scan again")
				} else {
					// The fix is a restart, with nothing to install.
					part.NotReadyBySettings("programs are still running this copy, which has no ML-KEM, although its file has been replaced. To use the new file, restart those programs")
				}
			}
			if use.Listening() {
				part.Use = machinereport.UseListening
			}
			old = append(old, part)
		}
	}
	return old
}

// linkedBy gives the programs and modules on the disk that need a
// library file: its LinkedBy, filled in by the disk search
// (disksearch.go). Other parts (programs, folders) give nothing.
func linkedBy(report *machinereport.Report, path string) []string {
	for _, library := range report.Libraries {
		if library.Path == path {
			return library.LinkedBy
		}
	}
	return nil
}

// namesOf is the names of the programs in these files, in order.
func namesOf(paths []string) []string {
	names := map[string]bool{}
	for _, path := range paths {
		names[softwarereport.FileName(path)] = true
	}
	return sortedNames(names)
}

func sortedNames(set map[string]bool) []string {
	names := []string{}
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
