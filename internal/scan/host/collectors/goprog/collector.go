package goprog

// The programs in the disk search, which offers every executable file, and which
// package each belongs to.

import (
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/dernspur/dernspur/internal/data/containerpaths"
	"github.com/dernspur/dernspur/internal/data/report/goreport"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/scan/host/collecting"
	"github.com/dernspur/dernspur/internal/scan/host/rootfinds"
)

// Collector finds the Go programs. It holds nothing.
type Collector struct{}

var (
	_ collecting.Recogniser = Collector{}
	_ collecting.Filed      = Collector{}
	_ collecting.Owned      = Collector{}
	_ collecting.Started    = Collector{}
)

// Wants says whether a file is worth checking for a Go program: on Windows
// a .exe, elsewhere a file marked executable.
func (Collector) Wants(path string, entry fs.DirEntry) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Ext(entry.Name()), ".exe")
	}
	info, err := entry.Info()
	return err == nil && info.Mode().Perm()&0o111 != 0
}

// Recognise reads the file; a Go program is added to the report. A Go
// program that carries Go's list of root certificates is noted for the trust
// stores (not one inside a container, whose roots are not the machine's). The
// file is not taken: a Go program can have OpenSSL built in too.
func (Collector) Recognise(report *machinereport.Report, path, full string, found collecting.Found) bool {
	program, isGo := Read(full)
	if !isGo {
		return false
	}
	addProgram(report, program, path, found)
	return false
}

// addProgram adds a Go program to the report under its path on the machine.
func addProgram(report *machinereport.Report, program Program, path string, found collecting.Found) {
	program.Path = path
	report.GoPrograms = append(report.GoPrograms, reportProgram(program))
	if program.RootList && containerpaths.Top(path) == "" {
		found.Note(rootfinds.GoLists, path)
	}
}

// reportProgram turns a Go program into the report's form.
func reportProgram(p Program) goreport.Program {
	return goreport.Program{
		Path: p.Path, GoVersion: p.GoVersion, MainModule: p.MainModule, Version: p.Version,
		UsesTLS: p.UsesTLS, DefaultGODEBUG: p.DefaultGODEBUG, CryptoModules: p.CryptoModules,
		FIPSModule: p.FIPSModule, BoringCrypto: p.BoringCrypto, FIPSOnly: p.FIPSOnly, OpenSSL: p.OpenSSL,
		Microsoft: p.Microsoft, RequiresFIPS: p.RequiresFIPS,
	}
}

// Files are the programs.
func (Collector) Files(report *machinereport.Report) []string {
	paths := []string{}
	for _, g := range report.GoPrograms {
		paths = append(paths, g.Path)
	}
	return paths
}

// Paths are the programs too: any can belong to a package.
func (Collector) Paths(report *machinereport.Report) []string { return Collector{}.Files(report) }

// SetPackage records the package that owns a program.
func (Collector) SetPackage(report *machinereport.Report, path string, p *softwarereport.Package) {
	for i := range report.GoPrograms {
		if report.GoPrograms[i].Path == path {
			report.GoPrograms[i].Package = p
		}
	}
}
