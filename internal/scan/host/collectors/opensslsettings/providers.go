package opensslsettings

// The providers that an OpenSSL is told to load and that are not its own. The Open
// Quantum Safe project's gives ML-KEM to OpenSSL 3.0 to 3.4, which have none, so without
// this such an OpenSSL would be called unable to do what it does.
//
// The openssl.cnf switches a provider on, and OpenSSL looks for its file in a folder that
// was fixed when it was built, or where the openssl.cnf says. In an image both are found
// as a container made from it would find them. A container that has another openssl.cnf
// than its image is not looked at.

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/containerpaths"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/opensslreport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/scan/host/containers"
	"github.com/dernspur/dernspur/internal/scan/host/libfiles"
	"github.com/dernspur/dernspur/internal/scan/host/regularfile"
	"github.com/dernspur/dernspur/internal/scan/host/sysconfig"
)

// ownProviders are those that come with OpenSSL. None adds a key exchange group that
// OpenSSL itself does not have.
var ownProviders = []string{"default", "base", "fips", "legacy", "null"}

// collectImageProviders looks at every OpenSSL of images that loads providers. Those of the
// machine are looked at with their settings (machine.go).
func collectImageProviders(report *machinereport.Report, root string) {
	inImages := []softwarereport.Library{}
	paths := []string{}
	for _, library := range report.Libraries {
		switch {
		case library.Name != "OpenSSL" || library.ConfigFolder == "" || library.ProviderFolder == "":
		case containerpaths.Top(library.Path) != "":
			inImages, paths = append(inImages, library), append(paths, library.Path)
		}
	}
	if len(inImages) == 0 {
		return
	}
	for _, image := range containers.Read(root).ImagesWith(paths) {
		if image.Container {
			continue
		}
		view := image.View(root)
		for _, library := range inImages {
			top := containerpaths.Top(library.Path)
			inside := strings.TrimPrefix(library.Path, top)
			if !slices.Contains(image.Layers, top) || containers.OnMachine(root, view.Locate(inside)) != library.Path {
				continue // not in this image, or replaced or deleted above
			}
			name, _ := image.Start.OpenSSLConfig(path.Join(library.ConfigFolder, configName))
			if name == "" {
				continue
			}
			variable, folder := image.Start.OpenSSLIncludes()
			// What could not be read is said by readConfig, which reads the same file.
			config, err := sysconfig.ReadOpenSSLConfigIn(view, name, sysconfig.IncludesFrom{Variable: variable, Folder: folder})
			if err != nil || config == nil {
				continue
			}
			library.ProviderFolder = image.Start.OpenSSLProviders(library.ProviderFolder)
			one := &opensslreport.ProviderImage{Name: image.Name, Layers: image.Layers}
			find := func(file string) string { _, place := view.Leads(file); return place }
			config = withOwnProvider(report, library, config, find, root)
			addProviders(report, library, one, config, find, root)
			addFIPSOnly(report, library, one, config, find, root) // fips.go
		}
	}
}

// onDisk gives where a file of the machine is, all links followed, "" if it is not there.
func onDisk(root, file string) string {
	place, err := filepath.EvalSymlinks(filepath.Join(root, file))
	if err != nil {
		return ""
	}
	return place
}

// withOwnProvider adds the provider that an OpenSSL loads by a second settings file of its
// own (softwarereport.Library.ProviderConfig), if it has one.
func withOwnProvider(report *machinereport.Report, library softwarereport.Library, config *sysconfig.OpenSSLConfig,
	find func(string) string, root string) *sysconfig.OpenSSLConfig {
	if library.ProviderConfig == "" {
		return config
	}
	place := find(library.ProviderConfig)
	if place == "" {
		return config // the provider is not installed
	}
	text, err := regularfile.Read(place)
	if err != nil {
		addProblems(report, "", []string{"could not read " + containers.OnMachine(root, place) + ": " + err.Error()})
		return config
	}
	return config.WithProviderFile(string(text))
}

// addProviders adds the providers that a configuration switches on to the report. find
// gives where on this machine a file is that the OpenSSL would open by this name, "" if
// there is none. image is nil for an OpenSSL that is not in one.
func addProviders(report *machinereport.Report, library softwarereport.Library, image *opensslreport.ProviderImage,
	config *sysconfig.OpenSSLConfig, find func(string) string, root string) {
	for _, provider := range config.Providers {
		if slices.Contains(ownProviders, provider) {
			continue
		}
		added := opensslreport.AddedProvider{Library: library.Path, Images: []opensslreport.ProviderImage{}, Config: config.Path, Provider: provider,
			Settings: sysconfig.SettingTexts(config.UsualDefaults), UsesCryptoPolicy: config.UsesCryptoPolicy}
		if place := find(moduleFile(library.ProviderFolder, config.ProviderModules[provider])); place != "" {
			added.File = containers.OnMachine(root, place)
			has, err := libfiles.HasMLKEMGroups(place)
			if err != nil && !os.IsNotExist(err) {
				addProblems(report, "", []string{"could not read " + added.File + ": " + err.Error()})
				added.File = "" // nothing is known of it
			}
			added.HasMLKEM = has
		}
		if image != nil {
			added.Images = append(added.Images, *image)
			// Images made from one another share the library and usually the settings.
			if i := slices.IndexFunc(report.OpenSSLProviders, func(p opensslreport.AddedProvider) bool { return sameButImages(p, added) }); i >= 0 {
				report.OpenSSLProviders[i].Images = append(report.OpenSSLProviders[i].Images, *image)
				continue
			}
		}
		report.OpenSSLProviders = append(report.OpenSSLProviders, added)
	}
}

// sameButImages says whether two entries say the same of different images.
func sameButImages(a, b opensslreport.AddedProvider) bool {
	return len(a.Images) > 0 && a.Library == b.Library && a.Config == b.Config && a.Provider == b.Provider && a.File == b.File &&
		a.HasMLKEM == b.HasMLKEM && a.UsesCryptoPolicy == b.UsesCryptoPolicy && slices.Equal(a.Settings, b.Settings)
}

// moduleFile gives the file that OpenSSL opens for a provider: module is a full path, or a
// name in its folder of providers, to which the system's ending is added if it has none.
func moduleFile(folder, module string) string {
	if filepath.Ext(module) == "" {
		switch runtime.GOOS {
		case "windows":
			module += ".dll"
		case "darwin":
			module += ".dylib"
		default:
			module += ".so"
		}
	}
	if path.IsAbs(module) || filepath.IsAbs(module) {
		return module
	}
	return path.Join(filepath.ToSlash(folder), module)
}
