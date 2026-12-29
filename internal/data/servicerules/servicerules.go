// Package servicerules is what the settings of services mean, from their text alone: whether
// a switch is on, and which TLS versions and groups a value leaves.
//
// The scan needs these rules to choose what goes in a report, and the service settings'
// subject to judge it, a saved report too. (opensslrules and gnutlsrules are the same for
// the settings of those libraries.)
package servicerules

import (
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/servicereport"
)

// IsOn says whether a switch is on, in the words that most programs take.
func IsOn(value string) bool {
	return slices.Contains([]string{"on", "true", "yes", "1"}, strings.ToLower(value))
}

// Key tells one setting from another: its place in a file.
func Key(s servicereport.Setting) string { return Where(s) + " " + s.Name }

// Where is the file, the line if the setting is in it, and the container if the
// file is in one.
func Where(s servicereport.Setting) string {
	return machinereport.AtLine(s.File, LineOf(s)) + InContainer(s)
}

// LineOf is the line of the file that a setting is, 0 for a default and for one
// from a command line.
func LineOf(s servicereport.Setting) int {
	if s.Default {
		return 0
	}
	return s.Line
}

// InContainer is " in Docker container web" for a setting of a service there.
func InContainer(s servicereport.Setting) string {
	if s.Container == "" {
		return ""
	}
	return " in " + s.Container
}

// HAProxyFlags are the words with no value that switch TLS 1.3 off.
var HAProxyFlags = []string{"no-tlsv13", "force-sslv3", "force-tlsv10", "force-tlsv11", "force-tlsv12"}

// VsftpdVersions are the settings that switch a version on or off, with the
// version each is for.
var VsftpdVersions = map[string]string{"ssl_sslv2": "SSLv2", "ssl_sslv3": "SSLv3", "ssl_tlsv1": "TLSv1",
	"ssl_tlsv1_1": "TLSv1.1", "ssl_tlsv11": "TLSv1.1", "ssl_tlsv1_2": "TLSv1.2", "ssl_tlsv12": "TLSv1.2",
	"ssl_tlsv1_3": "TLSv1.3", "ssl_tlsv13": "TLSv1.3"}
