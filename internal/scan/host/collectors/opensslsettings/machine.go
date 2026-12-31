package opensslsettings

// The openssl.cnf of each OpenSSL on this machine that is outside the system's library
// folders: one under /opt, or built into a program. The disk search finds those, after the
// system's own openssl.cnf was read with the libraries (package collectors/libraries).
//
// Such an OpenSSL often has a file of its own. Others were built to read the system's, and
// are then added to the users of that one.

import (
	"path/filepath"
	"slices"

	"github.com/hordwise/hordwise/internal/data/containerpaths"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensslreport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// readMachine reads the openssl.cnf of each OpenSSL that is not in a container: for the
// settings in it, unless they are in the report already, and for the providers that it
// switches on (providers.go).
func readMachine(report *machinereport.Report, root string) {
	read := map[string]*sysconfig.OpenSSLConfig{} // by name; nil for one that is not there
	for _, library := range report.Libraries {
		if library.Name != "OpenSSL" || library.ConfigFolder == "" || library.NoTLS || containerpaths.Top(library.Path) != "" {
			continue
		}
		name := filepath.Join(library.ConfigFolder, configName)
		config, done := read[name]
		if !done {
			var err error
			config, err = sysconfig.ReadNamedOpenSSLConfig(root, name, sysconfig.IncludesFrom{})
			if err != nil {
				addProblems(report, "", []string{"could not read `" + configName + "`: " + err.Error()})
			}
			read[name] = config
		}
		if config == nil {
			continue
		}
		if library.FoundBy == "disk search" {
			addMachineConfig(report, root, library, config)
		}
		if library.ProviderFolder != "" {
			find := func(file string) string { return onDisk(root, file) }
			config := withOwnProvider(report, library, config, find, root)
			addProviders(report, library, nil, config, find, root)
			addFIPSOnly(report, library, nil, config, find, root) // fips.go
		}
	}
}

// addMachineConfig notes that an OpenSSL reads this configuration. One file can have two
// names: Debian's /usr/lib/ssl/openssl.cnf is a link to /etc/ssl/openssl.cnf.
func addMachineConfig(report *machinereport.Report, root string, library softwarereport.Library, config *sysconfig.OpenSSLConfig) {
	place := onDisk(root, config.Path)
	i := slices.IndexFunc(report.OpenSSLConfigs, func(c opensslreport.Config) bool {
		return c.Path == config.Path || place != "" && onDisk(root, c.Path) == place
	})
	if i < 0 {
		addProblems(report, "", config.Unread)
		i = len(report.OpenSSLConfigs)
		report.OpenSSLConfigs = append(report.OpenSSLConfigs, opensslreport.Config{
			Path: config.Path, Libraries: []string{}, UsesCryptoPolicy: config.UsesCryptoPolicy,
			Includes: config.Includes, Providers: config.Providers, AutomaticProviders: []string{},
			Settings: sysconfig.SettingTexts(config.Settings), DefaultSettings: sysconfig.SettingTexts(config.Defaults),
			IncludedSettings: config.IncludedSettings(),
		})
	}
	users := &report.OpenSSLConfigs[i].Libraries
	if !slices.Contains(*users, library.Path) {
		// A list of its own, as the libraries' collector may still hold the one it gave.
		*users = append(slices.Clone(*users), library.Path)
	}
}
