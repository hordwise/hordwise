package sysconfig

import (
	"cmp"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/hordwise/hordwise/internal/data/opensslrules"
	"github.com/hordwise/hordwise/internal/data/report/opensslreport"
	"github.com/hordwise/hordwise/internal/scan/host/containers"
	"github.com/hordwise/hordwise/internal/scan/host/regularfile"
	"github.com/hordwise/hordwise/internal/scan/host/rootfs"
)

// OpenSSLConfig is what matters in OpenSSL's configuration file
// (openssl.cnf), and the files it includes, for cryptography.
type OpenSSLConfig struct {
	// Defaults are the TLS settings that OpenSSL applies to every connection
	// (systemDefaults), by name. Those of the crypto policy are not in it. A
	// program reads one of two parts of the file, and these are those of both:
	// UsualDefaults are what most programs get, and NodeDefaults what most builds
	// of Node.js get.
	Defaults, UsualDefaults, NodeDefaults []OpenSSLSetting

	// Path is the file read, for example /etc/pki/tls/openssl.cnf.
	Path string

	// Includes lists the files and folders it includes (".include"
	// lines, those of the included files too), and UsesCryptoPolicy says
	// whether one of them is the system crypto policy's OpenSSL settings, so
	// that the policy applies.
	Includes         []string
	UsesCryptoPolicy bool

	// RelativeIncludes says that one of the names is not a full path, so that two programs
	// can read different files by it.
	RelativeIncludes bool

	// Unread says which included files could not be read, and why, each as a
	// sentence without its full stop. One that does not exist is not among
	// them: OpenSSL passes over it, and so does this.
	Unread []string

	// Providers lists the OpenSSL 3 providers the file switches on
	// ("default", "legacy", "fips", "oqsprovider"), in alphabetical order.
	Providers []string

	// ProviderModules says what each of Providers is loaded from: the file that a "module"
	// line names, or else the provider's own name, which OpenSSL looks for in its folder of
	// providers with the system's ending (".so").
	ProviderModules map[string]string

	// ListsProviders says whether the file has a list of providers, even an empty one.
	ListsProviders bool

	// OnlyFIPS says whether OpenSSL can use no algorithms but its FIPS provider's when it
	// goes by this file: that provider is switched on, and either the usual one ("default")
	// is not, or the file asks for "fips=yes". Without that both can be on, and the usual
	// one gives what the FIPS provider lacks.
	OnlyFIPS bool

	// Settings lists the TLS settings made in the file and those it includes,
	// rather than through the crypto policy (MinProtocol, CipherString, Groups
	// and the like).
	Settings []OpenSSLSetting
}

// OpenSSLSetting is one TLS setting.
type OpenSSLSetting struct {
	Text string // "Groups = X25519"
	File string // the file that has it: OpenSSLConfig.Path, or one it includes
}

// SettingTexts gives the settings without their files.
func SettingTexts(settings []OpenSSLSetting) []string {
	texts := []string{}
	for _, setting := range settings {
		texts = append(texts, setting.Text)
	}
	return texts
}

// IncludedSettings gives those of Settings that are in an included file.
func (c *OpenSSLConfig) IncludedSettings() []opensslreport.IncludedSetting {
	included := []opensslreport.IncludedSetting{}
	for _, setting := range c.Settings {
		if setting.File != c.Path {
			included = append(included, opensslreport.IncludedSetting{Setting: setting.Text, Path: setting.File})
		}
	}
	return included
}

// tlsSettingNames are the openssl.cnf settings that change what TLS
// allows, as settingName gives them.
var tlsSettingNames = map[string]bool{
	"minprotocol": true, "maxprotocol": true, "protocol": true,
	"cipherstring": true, "ciphersuites": true, "groups": true, "curves": true,
	"signaturealgorithms": true, "options": true,
}

// ReadOpenSSLConfig reads openssl.cnf in the folder OpenSSL was built to
// use (its OPENSSLDIR, for example /etc/pki/tls). It returns nil (and no
// error) if the file does not exist.
//
// The file has [sections] of "name = value" lines. Providers are switched
// on like this (RHEL 9):
//
//	[provider_sect]
//	default = default_sect
//	##legacy = legacy_sect      (commented out: not switched on)
//	[default_sect]
//	activate = 1
//
// The files it includes are read too (opensslinclude.go). The crypto policy's
// settings are left out: they are read separately (ReadCryptoPolicy).
func ReadOpenSSLConfig(root, openSSLDir string) (*OpenSSLConfig, error) {
	return ReadNamedOpenSSLConfig(root, filepath.Join(openSSLDir, "openssl.cnf"), IncludesFrom{})
}

// ReadNamedOpenSSLConfig is ReadOpenSSLConfig for a file named in full, as
// OPENSSL_CONF does. root is "/", or the folder a running container's files are
// seen under: links are then followed as the container would. from is of the program that
// reads the file.
func ReadNamedOpenSSLConfig(root, path string, from IncludesFrom) (*OpenSSLConfig, error) {
	if rootfs.OwnMachine(root) {
		return readOpenSSLConfig(machineFiles{}, path, from)
	}
	return readOpenSSLConfig(containers.Rooted(root), path, from)
}

// ReadOpenSSLConfigIn is ReadNamedOpenSSLConfig for a file of a container or an
// image. The files named in the answer are the container's.
func ReadOpenSSLConfigIn(view *containers.View, path string, from IncludesFrom) (*OpenSSLConfig, error) {
	return readOpenSSLConfig(view, path, from)
}

func readOpenSSLConfig(files openSSLFiles, path string, from IncludesFrom) (*OpenSSLConfig, error) {
	data, err := regularfile.ReadLimit(files.Locate(path), regularfile.MaxSettings)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	reader := &openSSLReader{files: files, from: from, sections: map[string]map[string]openSSLValue{},
		config: &OpenSSLConfig{Path: path, Includes: []string{}, Providers: []string{}, Settings: []OpenSSLSetting{}}}
	reader.read(path, string(data), place{})

	config := reader.config
	config.Providers, config.ProviderModules = reader.providers()
	config.ListsProviders = reader.listsProviders()
	config.OnlyFIPS = reader.onlyFIPS()
	config.Defaults = systemDefaults(reader.sections, usualConf, NodeConf)
	config.UsualDefaults = systemDefaults(reader.sections, usualConf)
	config.NodeDefaults = systemDefaults(reader.sections, NodeConf)
	return config, nil
}

// openSSLValue is the value of a name in a section, and where it was set.
type openSSLValue struct {
	text   string
	file   string
	policy bool // it is the crypto policy's
	order  int  // when it was set: a program takes the settings of a section in this order
}

// providers gives the providers that are switched on. A "providers" line names the
// section with the list of them, which names each one's own section. modules is
// OpenSSLConfig.ProviderModules.
func (r *openSSLReader) providers() (found []string, modules map[string]string) {
	found, modules = []string{}, map[string]string{}
	for _, section := range r.sections {
		for provider, own := range r.sections[section["providers"].text] {
			if switchedOn(r.sections[own.text]["activate"].text) && !slices.Contains(found, provider) {
				found = append(found, provider)
				modules[provider] = cmp.Or(r.sections[own.text]["module"].text, r.sections[own.text]["identity"].text, provider)
			}
		}
	}
	sort.Strings(found)
	return found, modules
}

// onlyFIPS gives OpenSSLConfig.OnlyFIPS. A chain of names leads to what counts, as to the
// TLS settings: "openssl_conf = A" before any section, then in [A] "providers = B" and
// "alg_section = C", and "default_properties = fips=yes" in [C]. "fips_mode = yes" there is
// an older way to ask for the same.
//
// "?fips=yes" only prefers the FIPS provider, but counts as well: OpenSSL then took X25519
// from it and ML-KEM from the other, and the two together failed. (Tried in December 2026
// with OpenSSL 3.5.4 and the FIPS providers 3.1.2 and 3.5.4.)
func (r *openSSLReader) onlyFIPS() bool {
	start := r.sections[cmp.Or(r.sections[""][usualConf].text, r.sections["default"][usualConf].text)]
	others, fips := false, false
	for provider, own := range r.sections[start["providers"].text] {
		switch {
		case !switchedOn(r.sections[own.text]["activate"].text):
		case provider == "fips":
			fips = true
		case !slices.Contains([]string{"base", "legacy", "null"}, provider):
			others = true
		}
	}
	algorithms := r.sections[start["alg_section"].text]
	asked := switchedOn(algorithms["fips_mode"].text)
	for _, property := range strings.Split(strings.ToLower(algorithms["default_properties"].text), ",") {
		property = strings.TrimPrefix(strings.ReplaceAll(property, " ", ""), "?")
		asked = asked || property == "fips=yes" || property == "fips" // a name alone means "yes"
	}
	return fips && (asked || !others)
}

// listsProviders gives OpenSSLConfig.ListsProviders, by the names that a program follows.
func (r *openSSLReader) listsProviders() bool {
	start := cmp.Or(r.sections[""][usualConf].text, r.sections["default"][usualConf].text)
	list := r.sections[start]["providers"].text
	return list != "" && r.sections[list] != nil
}

// symCryptSection is the section of Azure Linux's symcrypt_prov.cnf that OpenSSL reads.
const symCryptSection = "symcrypt_prov_sect"

// WithProviderFile adds what the OpenSSL of Microsoft's Azure Linux takes from a second
// file, symcrypt_prov.cnf: it loads the SymCrypt provider that is described there, as if
// the openssl.cnf had it, whenever the openssl.cnf has a list of providers. text is the
// file's. The configuration itself is left as it is, as others can share it.
//
// Tried in December 2026 with Azure Linux 3 (OpenSSL 3.3.7, SymCrypt-OpenSSL 1.10.2).
func (c *OpenSSLConfig) WithProviderFile(text string) *OpenSSLConfig {
	reader := &openSSLReader{files: noFiles{}, sections: map[string]map[string]openSSLValue{}, config: &OpenSSLConfig{}}
	reader.read("", text, place{})
	own := reader.sections[symCryptSection]
	name := cmp.Or(own["identity"].text, "symcryptprovider")
	if !c.ListsProviders || !switchedOn(own["activate"].text) || slices.Contains(c.Providers, name) {
		return c
	}
	with := *c
	with.Providers = append(slices.Clone(c.Providers), name)
	slices.Sort(with.Providers)
	with.ProviderModules = maps.Clone(c.ProviderModules)
	with.ProviderModules[name] = cmp.Or(own["module"].text, name)
	return &with
}

// switchedOn says whether a value is one of OpenSSL's words for "yes".
func switchedOn(value string) bool {
	return slices.Contains([]string{"1", "yes", "true", "on"}, strings.ToLower(value))
}

// The names that a program starts from. Most builds of Node.js have one of their own,
// and take no notice of the usual one (tried with 22.22.1 and 24.24.0).
const (
	usualConf = "openssl_conf"
	NodeConf  = "nodejs_conf"
)

// namesGroups says whether a setting is the list of groups, by either of its names.
func namesGroups(name string) bool {
	return slices.Contains([]string{"groups", "curves"}, opensslrules.SettingName(name))
}

// systemDefaults gives the TLS settings OpenSSL applies to every connection
// of a program that reads the file and starts from one of these names. They are
// found by a chain of names: the line "openssl_conf = A" before any section,
// then "ssl_conf = B" in [A], "system_default = C" in [B], and the settings
// in [C]. A setting in a section nothing leads to does nothing, and nor does one
// that the crypto policy sets again further on, or that is set again under its other name
// ("Groups" and "Curves": the last of them counts, tried with OpenSSL 3.5.5).
func systemDefaults(sections map[string]map[string]openSSLValue, applications ...string) []OpenSSLSetting {
	defaults := []OpenSSLSetting{}
	for _, application := range applications {
		top := sections[""][application].text
		if top == "" {
			top = sections["default"][application].text
		}
		settings := sections[sections[sections[top]["ssl_conf"].text]["system_default"].text]
		lastGroups := 0
		for name, value := range settings {
			if namesGroups(name) {
				lastGroups = max(lastGroups, value.order)
			}
		}
		for name, value := range settings {
			if namesGroups(name) && value.order < lastGroups {
				continue
			}
			setting := OpenSSLSetting{Text: name + " = " + value.text, File: value.file}
			if tlsSettingNames[opensslrules.SettingName(name)] && !value.policy && !slices.Contains(defaults, setting) {
				defaults = append(defaults, setting)
			}
		}
	}
	slices.SortFunc(defaults, func(a, b OpenSSLSetting) int { return strings.Compare(a.Text, b.Text) })
	return defaults
}
