package opensslsettings

// An OpenSSL whose openssl.cnf leaves it only its FIPS provider's algorithms. This is how
// OpenSSL's own instructions set FIPS up, and it needs no FIPS mode of the machine, so it is
// common in images. The FIPS provider is a file with a version of its own: an OpenSSL 3.5 with
// the validated 3.1.2 beside it has no ML-KEM.

import (
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/opensslreport"
	"github.com/dernspur/dernspur/internal/data/report/processreport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/scan/host/collecting"
	"github.com/dernspur/dernspur/internal/scan/host/containers"
	"github.com/dernspur/dernspur/internal/scan/host/libfiles"
	"github.com/dernspur/dernspur/internal/scan/host/rootfs"
	"github.com/dernspur/dernspur/internal/scan/host/sysconfig"
)

// addFIPSOnly notes an OpenSSL whose configuration leaves it only its FIPS provider. The
// parameters are those of addProviders.
func addFIPSOnly(report *machinereport.Report, library softwarereport.Library, image *opensslreport.ProviderImage,
	config *sysconfig.OpenSSLConfig, find func(string) string, root string) {
	if !config.OnlyFIPS {
		return
	}
	only := opensslreport.FIPSOnly{Library: library.Path, Images: []opensslreport.ProviderImage{}, Config: config.Path}
	if place := find(moduleFile(library.ProviderFolder, config.ProviderModules["fips"])); place != "" {
		only.File = containers.OnMachine(root, place)
		version, err := libfiles.ProviderVersion(place)
		if err != nil && !os.IsNotExist(err) {
			addProblems(report, "", []string{"could not read " + only.File + ": " + err.Error()})
		}
		only.Version = version
	}
	if image != nil {
		// Images made from one another share the library and usually the settings.
		i := slices.IndexFunc(report.OpenSSLFIPSOnly, func(o opensslreport.FIPSOnly) bool {
			return len(o.Images) > 0 && o.Library == only.Library && o.Config == only.Config && o.File == only.File
		})
		if i >= 0 {
			report.OpenSSLFIPSOnly[i].Images = append(report.OpenSSLFIPSOnly[i].Images, *image)
			return
		}
		only.Images = append(only.Images, *image)
	}
	report.OpenSSLFIPSOnly = append(report.OpenSSLFIPSOnly, only)
}

// providerFolder gives the folder that a running program's OpenSSL loads its providers from:
// the one it was told, or the one that its libcrypto was built with. It is "" if neither is
// known, as for a program with OpenSSL built in.
func providerFolder(report *machinereport.Report, in collecting.StartedContainer, process processreport.Process) string {
	if folder := process.Settings[modulesVariable]; folder != "" {
		return folder
	}
	for _, file := range process.Files {
		if !(processreport.Program{Files: []string{file}}).Uses("libcrypto") {
			continue
		}
		for _, library := range report.Libraries {
			if library.Name == "OpenSSL" && in.Is != nil && in.Is(file, library.Path) {
				return library.ProviderFolder
			}
		}
		// One that the disk search has not read.
		if found, isIt, err := libfiles.Identify(rootfs.Locate(in.Root, file)); err == nil && isIt && found.Name == "OpenSSL" {
			return found.At(file).ModulesDir
		}
	}
	return ""
}

// fipsProvider reads the FIPS provider of a running program. file is its name for the
// program, with no folder if that is not known.
func fipsProvider(in collecting.StartedContainer, file string) *opensslreport.FIPSProvider {
	provider := &opensslreport.FIPSProvider{}
	if !filepath.IsAbs(file) && (in.Name == "" || !path.IsAbs(file)) {
		return provider
	}
	inside, place := file, onDisk("", file)
	if in.Name != "" {
		inside, place = containers.Rooted(in.Root).Leads(file)
	}
	if place == "" {
		return provider
	}
	provider.File = inside
	provider.Version, _ = libfiles.ProviderVersion(place) // one that cannot be read has no version
	return provider
}
