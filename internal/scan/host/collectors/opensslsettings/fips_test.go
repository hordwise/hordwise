//go:build !windows

package opensslsettings

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/processreport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/scan/host/collecting"
)

// OpenSSLs left with only their FIPS provider, whose version is read from its own file: of
// this machine, which need not be in FIPS mode, and of images that share a library.
func TestFIPSOnly(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the samples have Linux's names")
	}
	const storage = "/var/lib/containers/storage/overlay"
	const on = "openssl_conf = a\n.include /etc/ssl/fipsmodule.cnf\n[a]\nproviders = p\n[p]\nfips = f\nbase = b\n[b]\nactivate = 1\n"
	const module = "[f]\nactivate = 1\n"
	const both = "openssl_conf = a\n[a]\nproviders = p\n[p]\nfips = f\ndefault = f\n" + module
	const old, unsaid = "\x7fELF\x003.1.2\x00", "\x7fELF"
	root := t.TempDir()
	files(t, root, map[string]string{
		"/etc/ssl/openssl.cnf":          on,
		"/etc/ssl/fipsmodule.cnf":       module,
		"/usr/lib/ossl-modules/fips.so": old,
		"/opt/a/openssl.cnf":            "openssl_conf = a\n[a]\nproviders = p\n[p]\nfips = f\n[f]\nmodule = /opt/a/my.so\nactivate = 1\n",
		"/opt/a/my.so":                  unsaid,
		"/opt/gone/openssl.cnf":         "openssl_conf = a\n[a]\nproviders = p\n[p]\nfips = f\n" + module,
		"/opt/both/openssl.cnf":         both,

		storage + "-layers/layers.json":                     `[{"id":"base"},{"id":"fips","parent":"base"},{"id":"same","parent":"fips"}]`,
		storage + "-images/images.json":                     `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["fips:1"],"layer":"fips"},{"id":"3","names":["same:1"],"layer":"same"}]`,
		storage + "/base/diff/usr/lib/libcrypto.so.3":       "library",
		storage + "/base/diff/etc/ssl/openssl.cnf":          both,
		storage + "/fips/diff/etc/ssl/openssl.cnf":          on,
		storage + "/fips/diff/etc/ssl/fipsmodule.cnf":       module,
		storage + "/fips/diff/usr/lib/ossl-modules/fips.so": old,
		storage + "/same/diff/etc/motd":                     "hello",
	})
	openSSL := func(path, config string) softwarereport.Library {
		return softwarereport.Library{Name: "OpenSSL", Path: path, ConfigFolder: config, ProviderFolder: "/usr/lib/ossl-modules"}
	}
	report := &machinereport.Report{Libraries: []softwarereport.Library{
		openSSL("/usr/lib/libcrypto.so.3", "/etc/ssl"), openSSL("/opt/a/libcrypto.so.3", "/opt/a"), openSSL("/opt/both/libcrypto.so.3", "/opt/both"),
		{Name: "OpenSSL", Path: "/opt/gone/libcrypto.so.3", ConfigFolder: "/opt/gone", ProviderFolder: "/opt/gone"},
		openSSL(storage+"/base/diff/usr/lib/libcrypto.so.3", "/etc/ssl"),
	}}
	Collector{}.Collect(report, root, &collecting.Workspace{})
	got := []string{}
	for _, o := range report.OpenSSLFIPSOnly {
		images := []string{}
		for _, image := range o.Images {
			images = append(images, image.Name)
		}
		got = append(got, fmt.Sprintf("%s %s: %q %q %v", strings.TrimPrefix(o.Library, storage), o.Config, strings.TrimPrefix(o.File, storage), o.Version, images))
	}
	want := []string{
		`/usr/lib/libcrypto.so.3 /etc/ssl/openssl.cnf: "/usr/lib/ossl-modules/fips.so" "3.1.2" []`,
		`/opt/a/libcrypto.so.3 /opt/a/openssl.cnf: "/opt/a/my.so" "" []`,
		`/opt/gone/libcrypto.so.3 /opt/gone/openssl.cnf: "" "" []`,
		`/base/diff/usr/lib/libcrypto.so.3 /etc/ssl/openssl.cnf: "/fips/diff/usr/lib/ossl-modules/fips.so" "3.1.2" [Podman image fips:1 Podman image same:1]`,
	}
	if !slices.Equal(got, want) || len(report.Problems) != 0 || len(report.OpenSSLProviders) != 0 {
		t.Errorf("got\n%s\nwant\n%s\n%v", strings.Join(got, "\n"), strings.Join(want, "\n"), report.Problems)
	}
}

// Programs whose OPENSSL_CONF leaves them only the FIPS provider, which is looked for as their
// OpenSSL would: in the folder it was told, or that of the libcrypto they have loaded.
func TestFIPSOnlyOfPrograms(t *testing.T) {
	const only = "openssl_conf = a\n[a]\nproviders = p\n[p]\nfips = f\n[f]\nactivate = 1\n"
	const old = "\x7fELF\x003.1.2\x00"
	ending := map[string]string{"darwin": ".dylib"}[runtime.GOOS]
	if ending == "" {
		ending = ".so"
	}
	root := t.TempDir()
	files(t, root, map[string]string{
		"/fips.cnf": only, "/both.cnf": strings.Replace(only, "fips = f\n", "fips = f\ndefault = f\n", 1),
		"/told/fips" + ending: old, "/own/fips" + ending: strings.Replace(old, "3.1.2", "3.5.4", 1),
	})
	run := func(name, config string, settings ...string) processreport.Process {
		p := processreport.Process{Program: name, Files: []string{"/lib/libcrypto.so.3", "/lib/libssl.so.3"}, Settings: map[string]string{"OPENSSL_CONF": config}}
		if len(settings) > 0 {
			p.Settings[modulesVariable] = settings[0]
		}
		return p
	}
	processes := func(top string) []processreport.Process {
		builtIn := run("e", top+"/fips.cnf")
		builtIn.Files = nil
		return []processreport.Process{run("a", top+"/fips.cnf", top+"/told"), run("b", top+"/fips.cnf"), run("c", top+"/fips.cnf", top+"/gone"),
			run("d", top+"/both.cnf", top+"/told"), builtIn}
	}
	same := func(file, library string) bool { return file == library }
	for _, test := range []struct{ name, top string }{{"", root}, {"Docker container x", ""}} {
		in := collecting.StartedContainer{Name: test.name, Root: root, Is: same}
		if test.name == "" {
			in.Root = "/"
		}
		report := &machinereport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", Path: "/lib/libcrypto.so.3", ProviderFolder: test.top + "/own"}}}
		addConfigs(report, in, processes(test.top))
		got := []string{}
		for _, c := range report.RunningOpenSSLConfigs {
			text := strings.Join(c.Programs, ",") + ": "
			if c.FIPSOnly == nil {
				text += "all"
			} else {
				text += strings.TrimPrefix(c.FIPSOnly.File, test.top) + " " + c.FIPSOnly.Version
			}
			got = append(got, text)
		}
		slices.Sort(got)
		want := []string{"a: /told/fips" + ending + " 3.1.2", "b: /own/fips" + ending + " 3.5.4", "c,e:  ", "d: all"}
		if !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", test.name, got, want)
		}
	}
}
