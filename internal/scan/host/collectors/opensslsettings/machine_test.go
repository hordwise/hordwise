//go:build !windows

package opensslsettings

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/opensslreport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/scan/host/collecting"
)

// The openssl.cnf of copies of OpenSSL outside the library folders: a file of its own is
// added, and a copy that reads one that is in the report is added to its users.
func TestReadMachine(t *testing.T) {
	const incus = "/var/lib/incus/storage-pools/p/containers/i/rootfs"
	root := t.TempDir()
	files(t, root, map[string]string{
		"/etc/ssl/openssl.cnf":            chain,
		"/usr/lib/ssl/openssl.cnf":        "-> ../../../etc/ssl/openssl.cnf",
		"/opt/a/ssl/openssl.cnf":          chain + "Groups = X25519\n.include /opt/a/more.cnf\n",
		"/opt/a/more.cnf":                 "MinProtocol = TLSv1.2\n",
		"/opt/crypto/openssl.cnf":         chain,
		"/opt/libre/openssl.cnf":          chain,
		incus + "/etc/other/openssl.cnf":  chain + "Groups = X25519\n",
		"/etc/other/openssl.cnf":          chain,
		"/opt/broken/openssl.cnf/a.child": "a folder in place of the file",
	})
	disk := func(name, path, folder string) softwarereport.Library {
		return softwarereport.Library{Name: name, Path: path, ConfigFolder: folder, FoundBy: "disk search"}
	}
	noTLS := disk("OpenSSL", "/opt/crypto/tool", "/opt/crypto")
	noTLS.NoTLS = true
	system := disk("OpenSSL", "/usr/lib/libcrypto.so.3", "/usr/lib/ssl")
	system.FoundBy = "library folder"
	given := []string{system.Path}
	report := &machinereport.Report{
		OpenSSLConfigs: []opensslreport.Config{{Path: "/usr/lib/ssl/openssl.cnf", Libraries: given}},
		Libraries: []softwarereport.Library{system,
			disk("OpenSSL", "/opt/a/lib/libcrypto.so.3", "/opt/a/ssl"), disk("OpenSSL", "/opt/a/bin/server", "/opt/a/ssl"),
			disk("OpenSSL", "/opt/linked/web", "/etc/ssl"), // the system's, by its other name
			disk("OpenSSL", "/opt/none/web", "/opt/none"), disk("OpenSSL", "/opt/unknown/web", ""), noTLS,
			disk("LibreSSL", "/opt/libre/libcrypto.so", "/opt/libre"), disk("OpenSSL", incus+"/usr/lib/libcrypto.so.3", "/etc/other"),
		}}
	Collector{}.Collect(report, root, &collecting.Workspace{})
	got := []string{}
	for _, c := range report.OpenSSLConfigs {
		got = append(got, fmt.Sprintf("%s %v %v, %d included", c.Path, c.Libraries, c.DefaultSettings, len(c.IncludedSettings)))
	}
	want := []string{
		"/usr/lib/ssl/openssl.cnf [/usr/lib/libcrypto.so.3 /opt/linked/web] [], 0 included",
		"/opt/a/ssl/openssl.cnf [/opt/a/lib/libcrypto.so.3 /opt/a/bin/server] [Groups = X25519 MinProtocol = TLSv1.2], 1 included",
	}
	if !slices.Equal(got, want) || len(given) != 1 {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(report.Problems) != 0 || len(report.ContainerOpenSSLConfigs) != 1 {
		t.Errorf("problems %v, containers %+v", report.Problems, report.ContainerOpenSSLConfigs)
	}

	// Asked again, nothing is added twice; and a file that cannot be read is said once.
	report.Libraries = append(report.Libraries, disk("OpenSSL", "/opt/b/1", "/opt/broken"), disk("OpenSSL", "/opt/b/2", "/opt/broken"))
	before := slices.Clone(report.OpenSSLConfigs[1].Libraries)
	readMachine(report, root)
	if len(report.OpenSSLConfigs) != 2 || !slices.Equal(report.OpenSSLConfigs[1].Libraries, before) || len(report.Problems) != 1 {
		t.Errorf("again: %+v, %v", report.OpenSSLConfigs, report.Problems)
	}
}
