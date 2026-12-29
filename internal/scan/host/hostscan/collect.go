package hostscan

// This file collects the parts of a host report after the machine itself:
// libraries, FIPS mode, the crypto policy, openssl.cnf, Java and packages. Each
// step adds what it finds to the report, and anything that goes wrong to
// its problems, without stopping the others.

import (
	"runtime"
	"sort"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/scalar"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/scan/host/collectors"
	"github.com/dernspur/dernspur/internal/scan/host/packages"
	"github.com/dernspur/dernspur/internal/scan/host/problem"
	"github.com/dernspur/dernspur/internal/scan/host/sysconfig"
	"github.com/dernspur/dernspur/internal/subject"
)

// collectPackages asks the package manager which package each library
// and each Java came from, and lists the other cryptography packages
// installed. rpm, dpkg, apk, pacman and FreeBSD's pkg are supported so far (see
// packages.FindManager).
func collectPackages(report *machinereport.Report) {
	if runtime.GOOS == "windows" {
		collectWindowsPrograms(report)
		return
	}
	manager, installed, problems := packages.FindManager(report.Machine.OSID)
	report.Problems = append(report.Problems, problems...)
	if manager == nil {
		report.Notes = append(report.Notes, packages.SupportedNote())
		return
	}
	recordPackages(report, manager, installed)
}

// recordPackages asks the manager who owns what was found, and adds the
// other cryptography packages among those installed.
func recordPackages(report *machinereport.Report, manager packages.Manager, installed []packages.Package) {
	report.PackageManager = manager.Name()

	owners := map[string]bool{} // package names that own something found
	lookup := &ownerLookup{manager: manager, report: report}
	// The finders that ask the package manager themselves (the libraries,
	// the Java installations), in the order of the list.
	for _, finder := range subjects.Finders {
		if owning, ok := collectors.Asked(finder).(subject.Owning); ok {
			for _, name := range owning.FindOwners(report, lookup) {
				owners[name] = true
			}
		}
	}

	// Programs the finders found (Go programs) and Java archives found by
	// the disk search. There can be hundreds, so they are looked up together
	// where the package manager allows it. One archive can hold several
	// libraries, so each file is asked about once.
	owned := []subject.Owned{}
	for _, finder := range subjects.Finders {
		reader := collectors.Asked(finder)
		if _, owning := reader.(subject.Owning); owning {
			continue // asked above
		}
		if o, ok := reader.(subject.Owned); ok {
			owned = append(owned, o)
		}
	}
	if batcher, can := manager.(packages.Batcher); can {
		paths := []string{}
		for _, o := range owned {
			paths = append(paths, o.Paths(report)...)
		}
		batcher.Prefetch(paths)
	}
	for _, o := range owned {
		for _, path := range o.Paths(report) {
			if owner, found, err := manager.Owner(path); err == nil && found {
				o.SetPackage(report, path, toPackage(owner))
				owners[owner.Name] = true
			}
		}
	}
	for _, p := range installed {
		if packages.IsCrypto(p.Name) && !owners[p.Name] {
			report.Packages = append(report.Packages, *toPackage(p))
		}
	}
	// By name, so reports of the same machine can be compared.
	sort.Slice(report.Packages, func(i, j int) bool { return report.Packages[i].Name < report.Packages[j].Name })
}

// collectWindowsPrograms lists the installed programs (Windows has no
// package manager: they list themselves in the registry) that bring
// cryptography of their own, such as OpenSSL, Java, Python or a browser.
func collectWindowsPrograms(report *machinereport.Report) {
	programs, err := packages.WindowsPrograms()
	if err != nil {
		report.Problems = append(report.Problems, problem.CouldNot("read the installed programs", err))
		return
	}
	report.PackageManager = "Windows installed programs"
	for _, p := range programs {
		if packages.IsCryptoProgram(p.Name) {
			report.Packages = append(report.Packages, *toPackage(p))
		}
	}
}

// toPackage turns a package manager's answer into the report's form.
func toPackage(p packages.Package) *softwarereport.Package {
	return &softwarereport.Package{Manager: p.Manager, Name: p.Name, Version: p.FullVersion(), PURL: p.PURL(), Publisher: p.Publisher}
}

// collectFIPS reads whether the system is in FIPS mode. The libraries'
// configuration (OpenSSL's) depends on it, so it is read first.
func collectFIPS(report *machinereport.Report, root string) {
	report.FIPSMode = scalar.Unknown
	switch runtime.GOOS {
	case "linux":
		report.FIPSMode = scalar.ParseTri(sysconfig.ReadFIPS(root))
	case "windows":
		// The "System cryptography: Use FIPS compliant algorithms" switch.
		report.FIPSMode = scalar.ParseTri(sysconfig.ReadSystemWindowsFIPS())
		if report.FIPSMode.IsYes() {
			report.Notes = append(report.Notes,
				"Windows' FIPS mode is on. SChannel then leaves out curve25519 (x25519), which is not FIPS approved, even if its list names it. In tests on Windows Server 2025 and the Server 2028 preview, nothing else changed, and the ML-KEM groups stayed. Microsoft no longer recommends this setting.")
		}
	}
}

// ownerLookup gives the finders the package manager (subject.OwnerLookup).
type ownerLookup struct {
	manager packages.Manager
	report  *machinereport.Report
}

// Owner asks the package manager who owns a file.
func (l *ownerLookup) Owner(path string) (subject.Owner, bool, error) {
	owner, found, err := l.manager.Owner(path)
	if err != nil || !found {
		return subject.Owner{}, found, err
	}
	return subject.Owner{Package: toPackage(owner), Name: owner.Name, Upstream: owner.Upstream()}, true, nil
}

// InBaseSystem says whether a file is of the operating system's base, on a
// system whose package manager has such files.
func (l *ownerLookup) InBaseSystem(path string) bool {
	base, isBase := l.manager.(packages.BaseSystem)
	return isBase && base.InBaseSystem(path)
}
