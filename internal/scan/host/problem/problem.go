// Package problem words what a machine's scan could not do, for the Problems
// section of its report.
package problem

import (
	"errors"
	"io/fs"
	"runtime"
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// CouldNot says what could not be done and why: "Dernspur could not list the
// network addresses: no such device". what starts with a verb.
func CouldNot(what string, err error) string {
	return "Dernspur could not " + what + ": " + cause(err)
}

// cause is an error's text without the operation and the path that Go puts before
// it ("open /etc/x: permission denied"), as the problem has named the file already.
func cause(err error) string {
	if path, ok := err.(*fs.PathError); ok { // not one inside another error, whose words would be lost
		err = path.Err
	}
	return strings.TrimSuffix(err.Error(), ".") // Windows' own end with one
}

// Administrator is what a user of this system runs Dernspur as to read
// everything: "root", or "administrator" on Windows.
func Administrator() string { return machinereport.AdministratorOf(runtime.GOOS) }

// File is a file that could not be read, for AddFiles.
func File(path string, err error) machinereport.FileNotRead {
	return machinereport.FileNotRead{Path: path, Cause: cause(err), Refused: errors.Is(err, fs.ErrPermission)}
}

// AddFiles adds a problem to the report for each reason that files could not be read
// (FilesNotRead), so that one reason is said once and not for every file.
func AddFiles(report *machinereport.Report) {
	reasons := []machinereport.FileNotRead{} // without the path, in the order met
	paths := map[machinereport.FileNotRead][]string{}
	for _, file := range report.FilesNotRead {
		reason := machinereport.FileNotRead{Cause: file.Cause, Refused: file.Refused}
		if file.Refused {
			reason.Cause = "" // systems have several texts for it
		}
		if paths[reason] == nil {
			reasons = append(reasons, reason)
		}
		if !slices.Contains(paths[reason], file.Path) {
			paths[reason] = append(paths[reason], file.Path)
		}
	}
	for _, reason := range reasons {
		report.Problems = append(report.Problems, filesText(reason, paths[reason], !report.Machine.Administrator.IsYes()))
	}
}

// filesText is the problem of the files with one reason. advise says that running
// Dernspur as root would help, as it was not.
func filesText(reason machinereport.FileNotRead, paths []string, advise bool) string {
	several := len(paths) > 1
	count := wording.Count(len(paths), "file")
	switch {
	case reason.Refused:
		text, them := "Dernspur did not have permission to read "+paths[0], "it"
		if several {
			text, them = "Dernspur did not have permission to read "+count+": "+wording.List(paths), "them"
		}
		if advise {
			text += ". To include " + them + ", run Dernspur as " + Administrator() + "."
		}
		return text
	case several:
		return "Dernspur could not read " + count + " (" + reason.Cause + "): " + wording.List(paths)
	}
	return "Dernspur could not read " + paths[0] + ": " + reason.Cause
}
