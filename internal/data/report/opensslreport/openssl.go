// Package opensslreport is the part of a machine's report about OpenSSL's
// configuration files.
package opensslreport

import "github.com/dernspur/dernspur/internal/data/containerpaths"

// IncludedSetting is a TLS setting that is not in the configuration file itself
// but in one that it includes.
type IncludedSetting struct {
	Setting string `json:"setting"` // as in Settings
	Path    string `json:"path"`    // the file that has it
}

// RunningConfig is a configuration file that running programs were told to use, by
// OPENSSL_CONF or an option.
type RunningConfig struct {
	Path string `json:"path"`

	// Container names the running container that the programs are in ("Docker
	// container web"), "" for none. Path is then the file's place in it.
	Container string `json:"container,omitempty"`

	Programs []string `json:"programs"`

	// NamedBy is what named it, if not OPENSSL_CONF: Node.js's "--openssl-config". It is
	// "OPENSSL_CONF_INCLUDE" for OpenSSL's usual file, which no one named, where that variable
	// decides which files it includes.
	NamedBy string `json:"named_by,omitempty"`

	// StartsFrom is "nodejs_conf" for programs that read only the part of the file
	// that this name leads to, as most builds of Node.js do. DefaultSettings are
	// then those of that part.
	StartsFrom string `json:"starts_from,omitempty"`

	// Read is false if the file could not be read, when nothing below says
	// anything.
	Read             bool     `json:"read"`
	UsesCryptoPolicy bool     `json:"uses_crypto_policy"`
	Settings         []string `json:"settings"`

	// DefaultSettings are those of Settings that OpenSSL applies to every TLS
	// connection of a program that reads the file (see OpenSSLConfig).
	DefaultSettings []string `json:"default_settings"`

	IncludedSettings []IncludedSetting `json:"included_settings"` // as Config.IncludedSettings

	// FIPSOnly is the FIPS provider whose algorithms are all that the file leaves to these
	// programs (as FIPSOnly below); nil if it does not limit them so.
	FIPSOnly *FIPSProvider `json:"fips_only,omitempty"`
}

// FIPSProvider is the FIPS provider that a program's OpenSSL loads.
type FIPSProvider struct {
	File    string `json:"file"`    // in a container, its place there; "" if it was not found
	Version string `json:"version"` // what it says its version is, "" if that is not known
}

// ContainerConfig is the openssl.cnf of an image or a container, or a file that it
// includes, with settings that OpenSSL applies to every TLS connection. One without
// any of its own is not listed: Path is always the file that has the settings, as an
// image can add a file to a folder that the image below it includes.
type ContainerConfig struct {
	// Container names the running container that was seen to use the file, and
	// Programs what in it does; or, with no Programs, one that the file is mounted
	// into and that need not be running. Path is then its place in the container.
	// With no Container, the file is one of an image's layers, or of a container
	// that need not be running, and Path is its place on the machine.
	Path      string   `json:"path"`
	Container string   `json:"container,omitempty"`
	Programs  []string `json:"programs"`

	DefaultSettings []string `json:"default_settings"` // as Config.DefaultSettings

	// UnusedIn is each image that has the file and whose OpenSSL does not read it. The scan adds the file to those it says the image hides, which is
	// what is saved (machinereport.ContainerImage).
	UnusedIn []containerpaths.Image `json:"-"`
}

// Config is what matters in one openssl.cnf file.
type Config struct {
	// Path is the file, for example "/etc/pki/tls/openssl.cnf", and
	// Libraries the OpenSSL library files that use it (often several
	// versions share one), and programs with an OpenSSL built in.
	Path      string   `json:"path"`
	Libraries []string `json:"libraries"`

	// UsesCryptoPolicy says whether it includes the system crypto
	// policy's settings, so the policy applies to OpenSSL.
	UsesCryptoPolicy bool     `json:"uses_crypto_policy"`
	Includes         []string `json:"includes"`

	// Providers lists the OpenSSL 3 providers it switches on.
	Providers []string `json:"providers"`

	// AutomaticProviders lists the providers OpenSSL loads by itself,
	// whatever the file says: "base" and "fips" when the system is in FIPS
	// mode and the OpenSSL is Red Hat's, which then uses only the fips
	// provider's algorithms.
	AutomaticProviders []string `json:"automatic_providers"`

	// Settings are TLS settings made in the file ("MinProtocol = TLSv1.3") or
	// in one that it includes, which add to or change the crypto policy's.
	Settings []string `json:"settings"`

	// DefaultSettings are those of Settings that OpenSSL applies to every TLS
	// connection of a program that reads the file. One in a section that the
	// file does not name for this does nothing, and is only in Settings.
	DefaultSettings []string `json:"default_settings"`

	// IncludedSettings says which of Settings are in a file that this one
	// includes, and in which.
	IncludedSettings []IncludedSetting `json:"included_settings"`
}

// AddedProvider is an OpenSSL whose openssl.cnf switches on a provider that is not
// OpenSSL's own, such as the Open Quantum Safe project's. A provider can bring key
// exchange groups with it, and so give ML-KEM to an OpenSSL that is too old to have it.
type AddedProvider struct {
	// Library is the OpenSSL's libcrypto, by its path on the machine, and Images the
	// images whose copy of it this is about: none for one that is not in an image.
	Library string          `json:"library"`
	Images  []ProviderImage `json:"images"`

	Config   string `json:"config"`   // the openssl.cnf; in an image, its place there
	Provider string `json:"provider"` // its name in the file: "oqsprovider"

	// File is the provider's own file on the machine, "" if it was not found, and
	// HasMLKEM says whether the names of ML-KEM groups are in it.
	File     string `json:"file"`
	HasMLKEM bool   `json:"has_ml_kem"`

	// Settings are those that OpenSSL applies to every TLS connection, as
	// Config.DefaultSettings, but only for programs that read the usual part of the
	// file. UsesCryptoPolicy is as in Config.
	Settings         []string `json:"settings"`
	UsesCryptoPolicy bool     `json:"uses_crypto_policy"`
}

// FIPSOnly is an OpenSSL whose openssl.cnf leaves it only the algorithms of its FIPS
// provider, whether or not the machine is in FIPS mode. That provider has a version of its
// own, often an older one that was validated, and so can lack what OpenSSL itself has.
type FIPSOnly struct {
	Library string          `json:"library"` // as in AddedProvider
	Images  []ProviderImage `json:"images"`  // as in AddedProvider
	Config  string          `json:"config"`  // the openssl.cnf; in an image, its place there

	// File is the FIPS provider's own file on the machine, "" if it was not found, and
	// Version what it says its version is, "" if that is not known.
	File    string `json:"file"`
	Version string `json:"version"`
}

// ProviderImage tells an image from the others (containerpaths.Image).
type ProviderImage struct {
	Name   string   `json:"name"` // "" if it is not known
	Layers []string `json:"layers"`
}
