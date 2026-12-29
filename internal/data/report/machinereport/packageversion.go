package machinereport

import (
	"slices"
	"strings"
)

// PackageVersion gives the software's own version from its package ("5.4.2"
// from the package version "5.4.2-1.el10_3", "4.12" from FreeBSD's
// "4.12_4"), and whether the package was found. The version is "" if
// there is no package.
//
// The report has a package beside the program that it brought, if the disk search recognised
// that, and only otherwise in the list of packages. Tailscale and NetBird are Go programs.
func (report *Report) PackageVersion(name string) (string, bool) {
	all := slices.Clone(report.Packages)
	for _, program := range report.GoPrograms {
		if program.Package != nil {
			all = append(all, *program.Package)
		}
	}
	for _, p := range all {
		if p.Name != name {
			continue
		}
		version := p.Version
		if _, after, epoch := strings.Cut(version, ":"); epoch {
			version = after
		}
		for _, mark := range []string{"-", "_", "+", "~"} { // the distribution's own release
			version, _, _ = strings.Cut(version, mark)
		}
		return version, true
	}
	return "", false
}
