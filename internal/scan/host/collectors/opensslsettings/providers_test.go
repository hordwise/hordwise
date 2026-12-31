//go:build !windows

package opensslsettings

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
)

// The providers of the machine's OpenSSL, of one elsewhere on the disk and of images. The
// openssl.cnf and the provider's file are found as each OpenSSL would: a link in an image
// means the image's own file, and a layer above can add either.
func TestProviders(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the samples have Linux's names")
	}
	const storage = "/var/lib/containers/storage/overlay"
	const on = "openssl_conf = a\n[a]\nproviders = p\nssl_conf = b\n[b]\nsystem_default = c\n[p]\ndefault = d\noqsprovider = o\n[d]\nactivate = 1\n[o]\nactivate = 1\n"
	const asks = "[c]\nGroups = X25519MLKEM768\n"
	const module = "\x7fELF X25519MLKEM768"
	root := t.TempDir()
	files(t, root, map[string]string{
		"/etc/ssl/openssl.cnf":                 on + asks,
		"/usr/lib/ossl-modules/oqsprovider.so": "\x7fELF x25519_kyber768",
		"/opt/new/ssl/openssl.cnf":             strings.Replace(on, "[o]\n", "[o]\nmodule = /opt/new/other.so\n", 1),
		"/opt/new/other.so":                    module,
		"/opt/plain/openssl.cnf":               "openssl_conf = a\n[a]\nproviders = p\n[p]\ndefault = d\nlegacy = d\n[d]\nactivate = 1\n",

		storage + "-layers/layers.json":                           `[{"id":"base"},{"id":"oqs","parent":"base"},{"id":"same","parent":"oqs"},{"id":"gone","parent":"base"}]`,
		storage + "-images/images.json":                           `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["oqs:1"],"layer":"oqs"},{"id":"3","names":["same:1"],"layer":"same"},{"id":"4","names":["gone:1"],"layer":"gone"}]`,
		storage + "/base/diff/usr/lib/libcrypto.so.3":             "library",
		storage + "/base/diff/usr/lib/ssl/openssl.cnf":            "-> /etc/ssl/openssl.cnf",
		storage + "/base/diff/etc/ssl/openssl.cnf":                "[other]\n",
		storage + "/oqs/diff/etc/ssl/openssl.cnf":                 on + asks,
		storage + "/oqs/diff/usr/lib/ossl-modules/oqsprovider.so": "-> /opt/oqs.so",
		storage + "/oqs/diff/opt/oqs.so":                          module,
		storage + "/same/diff/etc/motd":                           "hello",
		storage + "/gone/diff/etc/ssl/openssl.cnf":                on,
	})
	openSSL := func(path, config, modules string) softwarereport.Library {
		return softwarereport.Library{Name: "OpenSSL", Path: path, ConfigFolder: config, ProviderFolder: modules}
	}
	report := &machinereport.Report{Libraries: []softwarereport.Library{
		openSSL("/usr/lib/libcrypto.so.3", "/etc/ssl", "/usr/lib/ossl-modules"),
		openSSL("/opt/new/lib/libcrypto.so.3", "/opt/new/ssl", "/opt/new/lib/ossl-modules"),
		openSSL("/opt/plain/libcrypto.so.3", "/opt/plain", "/opt/plain/ossl-modules"),
		openSSL("/opt/none/libcrypto.so.3", "/opt/none", "/opt/none/ossl-modules"),
		openSSL("/usr/lib/libcrypto.so.1.1", "/etc/ssl", ""), // too old for providers
		openSSL(storage+"/base/diff/usr/lib/libcrypto.so.3", "/usr/lib/ssl", "/usr/lib/ossl-modules"),
	}}
	readMachine(report, root)
	collectImageProviders(report, root)
	got := []string{}
	for _, p := range report.OpenSSLProviders {
		images := []string{}
		for _, image := range p.Images {
			images = append(images, image.Name)
		}
		got = append(got, fmt.Sprintf("%s %s: %s %s %v %v %v", strings.TrimPrefix(p.Library, storage), p.Config, p.Provider, strings.TrimPrefix(p.File, storage), p.HasMLKEM, p.Settings, images))
	}
	want := []string{
		"/usr/lib/libcrypto.so.3 /etc/ssl/openssl.cnf: oqsprovider /usr/lib/ossl-modules/oqsprovider.so false [Groups = X25519MLKEM768] []",
		"/opt/new/lib/libcrypto.so.3 /opt/new/ssl/openssl.cnf: oqsprovider /opt/new/other.so true [] []",
		"/base/diff/usr/lib/libcrypto.so.3 /usr/lib/ssl/openssl.cnf: oqsprovider /oqs/diff/opt/oqs.so true [Groups = X25519MLKEM768] [Podman image oqs:1 Podman image same:1]",
		"/base/diff/usr/lib/libcrypto.so.3 /usr/lib/ssl/openssl.cnf: oqsprovider  false [] [Podman image gone:1]",
	}
	if !slices.Equal(got, want) || len(report.Problems) != 0 {
		t.Errorf("got\n%s\nwant\n%s\n%v", strings.Join(got, "\n"), strings.Join(want, "\n"), report.Problems)
	}
}

// Azure Linux's OpenSSL loads Microsoft's provider by a second file, which each image can
// have or lack.
func TestProviderByItsOwnFile(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the samples have Linux's names")
	}
	const storage = "/var/lib/containers/storage/overlay"
	const second = "/etc/pki/tls/symcrypt_prov.cnf"
	const on = "openssl_conf = a\n[a]\nproviders = p\nssl_conf = b\n[b]\nsystem_default = c\n[c]\nGroups = X25519MLKEM768\n[p]\ndefault = d\n[d]\nactivate = 1\n"
	const symcrypt = "[symcrypt_prov_sect]\nactivate = 1\nidentity = symcryptprovider\n"
	root := t.TempDir()
	files(t, root, map[string]string{
		"/etc/pki/tls/openssl.cnf": on, second: symcrypt,
		"/usr/lib/ossl-modules/symcryptprovider.so": "\x7fELF X25519MLKEM768",

		storage + "-layers/layers.json":                                  `[{"id":"azure"},{"id":"off","parent":"azure"}]`,
		storage + "-images/images.json":                                  `[{"id":"1","names":["azure:1"],"layer":"azure"},{"id":"2","names":["off:1"],"layer":"off"}]`,
		storage + "/azure/diff/usr/lib/libcrypto.so.3":                   "library",
		storage + "/azure/diff/etc/pki/tls/openssl.cnf":                  on,
		storage + "/azure/diff" + second:                                 symcrypt,
		storage + "/azure/diff/usr/lib/ossl-modules/symcryptprovider.so": "\x7fELF X25519MLKEM768",
		storage + "/off/diff" + second:                                   "[symcrypt_prov_sect]\n",
	})
	openSSL := func(path, provider string) softwarereport.Library {
		return softwarereport.Library{Name: "OpenSSL", Path: path, ConfigFolder: "/etc/pki/tls", ProviderFolder: "/usr/lib/ossl-modules", ProviderConfig: provider}
	}
	report := &machinereport.Report{Libraries: []softwarereport.Library{
		openSSL("/usr/lib/libcrypto.so.3", second),
		openSSL("/usr/lib/other/libcrypto.so.3", ""), // reads the same openssl.cnf, and not the second
		openSSL("/usr/lib/gone/libcrypto.so.3", "/etc/none.cnf"),
		openSSL(storage+"/azure/diff/usr/lib/libcrypto.so.3", second),
	}}
	readMachine(report, root)
	collectImageProviders(report, root)
	got := []string{}
	for _, p := range report.OpenSSLProviders {
		names := []string{}
		for _, image := range p.Images {
			names = append(names, image.Name)
		}
		got = append(got, fmt.Sprintf("%s %s %v %v", strings.TrimPrefix(p.Library, storage), p.Provider, p.HasMLKEM, names))
	}
	want := []string{"/usr/lib/libcrypto.so.3 symcryptprovider true []", "/azure/diff/usr/lib/libcrypto.so.3 symcryptprovider true [Podman image azure:1]"}
	if !slices.Equal(got, want) || len(report.Problems) != 0 {
		t.Errorf("got\n%s\n%v", strings.Join(got, "\n"), report.Problems)
	}
}
