package libraries

// The libraries and the package manager: which package owns each library,
// and what the package says about it.

import (
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/catalogue"
	"github.com/dernspur/dernspur/internal/data/containerpaths"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/scan/host/collecting"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// FindOwners asks the package manager which package each library came from,
// and gives the names of the packages that own one. A library no package
// owns is marked, for the report's PATH column.
func (Collector) FindOwners(report *machinereport.Report, lookup collecting.OwnerLookup) []string {
	names, baseSystem := []string{}, []string{}
	for i := range report.Libraries {
		library := &report.Libraries[i]
		if containerpaths.Top(library.Path) != "" {
			continue // in a container or image: this machine's packages do not own it
		}
		owner, found, err := lookup.Owner(library.Path)
		if err != nil {
			report.Problems = append(report.Problems, err.Error())
			continue
		}
		if !found {
			if lookup.InBaseSystem(library.Path) {
				baseSystem = append(baseSystem, library.Path)
				continue
			}
			// Shown in the report's PATH column, not as a note each.
			library.NotFromPackage = true
			continue
		}
		library.Package = owner.Package
		names = append(names, owner.Name)
		// Libraries without version text (NSS, Nettle) get the
		// package's upstream version.
		if library.UpstreamVersion == "" && owner.Upstream != "" && !isOpenSSLProvider(library.Name) &&
			packageVersionIsLibrarys(library.Name, owner.Name) {
			library.UpstreamVersion = owner.Upstream
		}
	}
	if len(baseSystem) > 0 {
		report.Notes = append(report.Notes, baseSystemNote(baseSystem))
	}
	return names
}

// baseSystemNote says why files of FreeBSD's base system have no package.
func baseSystemNote(paths []string) string {
	if len(paths) == 1 {
		return paths[0] + " is part of the FreeBSD base system, which `freebsd-update` updates as a whole. It does not belong to a package."
	}
	return "These files are part of the FreeBSD base system, which `freebsd-update` updates as a whole: " + wording.List(paths) + ". They do not belong to a package."
}

// isOpenSSLProvider says whether a library entry is one of OpenSSL's own
// provider modules ("OpenSSL FIPS provider" and the like, see libfiles).
// They come in OpenSSL's packages, whose version is not necessarily the
// provider file's (Red Hat's FIPS provider package can be 3.0.7 beside
// OpenSSL 3.5), so it is not copied into UpstreamVersion. Providers from
// other projects, such as the Open Quantum Safe provider, have packages of
// their own, whose version is theirs.
func isOpenSSLProvider(name string) bool {
	return strings.HasPrefix(name, "OpenSSL") && strings.Contains(name, "provider")
}

// packageNames are what the name of a library's own package holds, in small
// letters. A distribution can change the name's start and end ("libgnutls30",
// "mozilla-nss", "libssl3t64", Alpine's "libcrypto3").
var packageNames = map[string][]string{
	"OpenSSL": {"ssl", "libcrypto"}, "LibreSSL": {"libressl"}, "AWS-LC": {"aws-lc", "awslc"},
	"GnuTLS": {"gnutls"}, "NSS": {"nss"}, "Nettle": {"nettle"}, "Libgcrypt": {"gcrypt"}, "libssh": {"libssh"},
	"liboqs": {"liboqs"}, "Mbed TLS": {"mbed"}, "Botan": {"botan"}, "wolfSSL": {"wolfssl"},
	// Erlang's package has the version of Erlang, never that of its ssl or ssh.
	catalogue.ErlangTLS: {}, catalogue.ErlangSSH: {},
	catalogue.Paramiko: {"paramiko"}, catalogue.AsyncSSH: {"asyncssh"}, catalogue.NodeSSH2: {"ssh2"}, catalogue.NetSSH: {"net-ssh"},
	catalogue.PHPSecLib: {"phpseclib"}, catalogue.SSHNET: {"sshnet", "ssh.net"},
}

// packageVersionIsLibrarys says whether a package's version can stand for
// the library's own: only if the package is named after the library. Firefox
// and Thunderbird ship their own NSS, and "firefox-esr 153" says nothing
// about which NSS that is; nor is "chromium 150" a version of BoringSSL,
// which has none.
func packageVersionIsLibrarys(library, packageName string) bool {
	names, listed := packageNames[library]
	if !listed {
		return library != "BoringSSL"
	}
	return slices.ContainsFunc(names, func(name string) bool {
		return strings.Contains(strings.ToLower(packageName), name)
	})
}
