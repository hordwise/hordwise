package collecting

// Which package each thing found came from.

import (
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
)

// Owned is implemented by a finder whose items can belong to a package, so
// the scan asks the package manager who owns each (in one batch, as there
// can be hundreds).
type Owned interface {
	// Paths are the paths to ask about.
	Paths(report *machinereport.Report) []string
	// SetPackage records the package that owns the file at path.
	SetPackage(report *machinereport.Report, path string, p *softwarereport.Package)
}

// Owning is implemented by a finder that does more with the package manager
// than Owned allows: its items also take facts from the package (a
// library's upstream version), and the package manager may say that a file
// belongs to the base system. The scan gives it the package manager's
// answers; it sets the packages and says which packages own something, so
// the leftover cryptography packages can be listed.
type Owning interface {
	FindOwners(report *machinereport.Report, owners OwnerLookup) (names []string)
}

// OwnerLookup is the package manager, as far as a finder needs it.
type OwnerLookup interface {
	// Owner says which package owns the file at path. Errors are added to
	// the report's problems by the caller.
	Owner(path string) (owner Owner, found bool, err error)
	// InBaseSystem says whether a file is part of the operating system's base
	// (FreeBSD), which is not made of packages.
	InBaseSystem(path string) bool
}

// Owner is the package that owns a file.
type Owner struct {
	// Package is the package in the report's form.
	Package *softwarereport.Package
	// Name is the package's name, and Upstream the version it carries of the
	// software itself (without the distribution's release number).
	Name, Upstream string
}
