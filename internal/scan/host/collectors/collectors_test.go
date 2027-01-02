package collectors

// A safety net for the optional interfaces of package collecting.
//
// The scan asks each collector whether it also does something more, and passes over one
// that does not. A method with a misspelt name or a changed parameter therefore means "no",
// without an error. Two things guard against that: beside each collector, a line such as
// "_ collecting.Searcher = Collector{}", which does not compile if the method no longer
// matches; and the table here, which says what every collector offers. (Package subject/list
// has the same for the subjects.)

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/scan/host/collecting"
)

// offers says whether a collector meets an interface.
type offers struct {
	name string
	asks func(collector any) bool
}

// meets makes an offers for the interface T.
func meets[T any](name string) offers {
	return offers{name, func(collector any) bool { _, ok := collector.(T); return ok }}
}

// What the scan asks the finders, and the readers of parts, for. A new interface in package
// collecting is added here too. (The Owned of a finder has the method of Pathed, but the scan
// asks no finder for Pathed.)
var (
	finderOptions = []offers{
		meets[collecting.Collecting]("Collecting"),
		meets[collecting.Needing]("Needing"),
		meets[collecting.Recogniser]("Recogniser"),
		meets[collecting.Searcher]("Searcher"),
		meets[collecting.Filed]("Filed"),
		meets[collecting.Folders]("Folders"),
		meets[collecting.Owned]("Owned"),
		meets[collecting.Owning]("Owning"),
		meets[collecting.Started]("Started"),
	}
	partOptions = []offers{
		meets[collecting.Collecting]("Collecting"),
		meets[collecting.Needing]("Needing"),
		meets[collecting.Searcher]("Searcher"),
		meets[collecting.AfterRunning]("AfterRunning"),
		meets[collecting.Started]("Started"),
		meets[collecting.Probing]("Probing"),
		meets[collecting.Pathed]("Pathed"),
		meets[collecting.Unused]("Unused"),
		meets[collecting.Watched]("Watched"),
	}
)

// offered is what each collector offers, by its name. When one gains or loses something on
// purpose, change its line; if this test fails and nothing was meant to change, a method has
// been renamed or its parameters have.
var offered = map[string][]string{
	"library":               {"Collecting", "Searcher", "Filed", "Folders", "Owning"},
	"java":                  {"Collecting", "Searcher", "Folders", "Owning", "Started"},
	"java_library":          {"Recogniser", "Filed", "Owned"},
	"dotnet_program":        {"Needing", "Recogniser", "Filed"},
	"go_program":            {"Recogniser", "Filed", "Owned", "Started"},
	"openssh_in_containers": {"Recogniser", "Filed", "Started"},

	"signing_keys":         {"Collecting"},
	"trust_stores":         {"Collecting", "Searcher", "Started", "Pathed"},
	"disk":                 {"Collecting", "Pathed"},
	"tang_server":          {"Collecting", "AfterRunning"},
	"crypto_policy":        {"Collecting", "Started", "Pathed", "Unused"},
	"openssh_server":       {"Collecting", "Pathed", "Watched"},
	"openssh_client":       {"Collecting", "Pathed"},
	"vpn":                  {"Collecting", "Started", "Pathed", "Watched"},
	"schannel":             {"Collecting", "Watched"},
	"windows_crypto":       {"Collecting"},
	"dotnet_framework":     {"Collecting"},
	"kerberos":             {"Collecting"},
	"smb":                  {"Collecting"},
	"rdp":                  {"Collecting"},
	"citrix":               {"Collecting", "Needing"},
	"radius":               {"Collecting"},
	"rustdesk":             {"Collecting", "AfterRunning"},
	"winhttp":              {"Collecting"},
	"machine_certificates": {"Collecting", "Needing", "AfterRunning", "Pathed"},
	"certificate_files":    {"Collecting", "Needing", "Searcher"},
	"encryption_keys":      {"Collecting", "Searcher"},
	"service_settings":     {"Collecting", "Started"},
	"openssl_settings":     {"Collecting", "Started", "Pathed", "Unused"},
	"gnutls_settings":      {"Collecting", "Started"},
	"nodejs":               {"Started"},
	"services":             {"Probing"},
}

func TestEachCollectorOffersWhatItShould(t *testing.T) {
	seen := map[string]bool{}
	check := func(readers []collecting.Reader, options []offers) {
		used := map[string]bool{}
		for _, reader := range readers {
			if seen[reader.Name] {
				t.Errorf("two collectors have the name %q", reader.Name)
			}
			seen[reader.Name] = true
			got := []string{}
			for _, option := range options {
				if option.asks(reader.Collector) {
					got = append(got, option.name)
					used[option.name] = true
				}
			}
			if want := offered[reader.Name]; !slices.Equal(got, want) {
				t.Errorf("the collector %q offers %q, but should offer %q", reader.Name, got, want)
			}
		}
		for _, option := range options {
			if !used[option.name] {
				t.Errorf("no collector offers %s", option.name)
			}
		}
	}
	check(All().Finders, finderOptions)
	check(All().Parts, partOptions)
	for name := range offered {
		if !seen[name] {
			t.Errorf("no collector has the name %q", name)
		}
	}
}

// TestEveryInterfaceIsInTheTable reads the scan's source for the interfaces it asks
// collectors for, so that a new one cannot be left out of the lists above.
func TestEveryInterfaceIsInTheTable(t *testing.T) {
	asked := regexp.MustCompile(`(?:\.\(|Offering\[)(?:collecting\.)?([A-Z]\w+)[)\]]`)
	seen := map[string]bool{}
	for _, folder := range []string{"../hostscan", "../collecting"} {
		err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			source, err := os.ReadFile(path)
			for _, match := range asked.FindAllStringSubmatch(string(source), -1) {
				if strings.HasSuffix(folder, "collecting") || strings.Contains(match[0], "collecting.") {
					seen[match[1]] = true
				}
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for name := range seen {
		is := func(option offers) bool { return option.name == name }
		if !slices.ContainsFunc(finderOptions, is) && !slices.ContainsFunc(partOptions, is) {
			t.Errorf("the scan asks for collecting.%s, which this test does not have: add it to the lists above", name)
		}
	}
	if len(seen) < 12 {
		t.Errorf("found only %d interfaces that the scan asks for: is this test looking in the right folder?", len(seen))
	}
}

// What is read of a running program's environment and command line is settled
// here, in one list: both can hold passwords, so a new setting is a decision
// and not a detail of the collector that wants it. (A variable that cannot hold a
// secret may be added without asking; anything on a command line may not.)
//
// One more is not asked for this way: "--data-root" of a running dockerd, agreed 2026-12-27,
// which package containers reads itself (dockerd.go says why).
func TestStartSettingsAreTheAgreedOnes(t *testing.T) {
	got := []string{}
	for _, started := range collecting.Offering[collecting.Started](All().All()) {
		for _, setting := range started.StartSettings() {
			from := setting.Variables
			if setting.Arguments {
				from = append([]string{"the command line"}, from...)
			}
			got = append(got, setting.Name+" from "+strings.Join(from, ", "))
		}
	}
	want := []string{
		"jdk.tls.namedGroups from the command line, JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS, _JAVA_OPTIONS",
		"jdk.tls.client.protocols from the command line, JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS, _JAVA_OPTIONS",
		"jdk.tls.server.protocols from the command line, JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS, _JAVA_OPTIONS",
		"java.security.properties from the command line, JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS, _JAVA_OPTIONS",
		"GODEBUG from GODEBUG",
		"GOLANG_FIPS from GOLANG_FIPS",
		"GOFIPS from GOFIPS, GOLANG_FIPS",            // Microsoft's Go; kept as on, off or not set
		"NB_ENABLE_PQ_MLKEM from NB_ENABLE_PQ_MLKEM", // NetBird's
		"configFile from the command line",           // this and the next two are Traefik's
		"providers.file.directory from the command line, TRAEFIK_PROVIDERS_FILE_DIRECTORY",
		"providers.file.filename from the command line, TRAEFIK_PROVIDERS_FILE_FILENAME",
		"serversTransport from the command line", // its settings about TLS
		// The folders where Traefik looks for a settings file (any variable that can hold no
		// secret may be read, 2026-12-24).
		"traefik folders from XDG_CONFIG_HOME, HOME",
		"nginx -c from the command line", // this and the next nine name settings files, agreed 2026-12-26
		"haproxy -f from the command line",
		"envoy -c from the command line",
		"caddy --config from the command line, XDG_CONFIG_HOME, HOME",
		"redis-server FILE from the command line",
		"valkey-server FILE from the command line",
		"httpd -f from the command line",
		"mosquitto -c from the command line",
		"stunnel FILE from the command line",
		"sshd -f from the command line",
		"postgres -D from the command line",
		"mysqld --defaults-file from the command line",
		// The folder it is in: names in its settings start there.
		"envoy folder from ",
		"caddy folder from ",
		// These keep settings about TLS and SSH from the command line itself, agreed
		// 2026-12-26: of the names listed in serviceconf/given.go and no others.
		"postgres -c from the command line",
		"mysqld --tls from the command line",
		"redis-server --tls from the command line",
		"valkey-server --tls from the command line",
		"httpd -D from the command line",
		"exim -D from the command line",
		"envoy --config-yaml from the command line",
		"sshd -o from the command line",
		"OPENSSL_CONF from OPENSSL_CONF",
		"--openssl-config from the command line, NODE_OPTIONS", // this and the next two are Node.js's
		"--openssl-shared-config from the command line, NODE_OPTIONS",
		"folder with OPENSSL_CONF from OPENSSL_CONF",
		"OPENSSL_CONF_INCLUDE from OPENSSL_CONF_INCLUDE",
		"OPENSSL_MODULES from OPENSSL_MODULES", // a folder; can hold no secret
		"GNUTLS_SYSTEM_PRIORITY_FILE from GNUTLS_SYSTEM_PRIORITY_FILE",
		"--tls-max-v1.2 from the command line, NODE_OPTIONS",
	}
	if !slices.Equal(got, want) {
		t.Errorf("settings read:\n%s\nagreed:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestNeedsCanBeMet checks what the collectors say they need collected first
// (collecting.Needing): every name reads a part of the report, and no two need
// each other. The scan itself passes over such a mistake.
func TestNeedsCanBeMet(t *testing.T) {
	before, after, faults := All().CollectingOrder()
	for _, fault := range faults {
		t.Error(fault)
	}
	if got := len(before) + len(after); got != len(All().Parts) {
		t.Errorf("%d parts are collected, of %d", got, len(All().Parts))
	}
}

// TestUsersOfTheTrustStoresSayTheyNeedThem reads the source of each collector
// for truststore.Pool: one that takes what the trust stores' collector left there
// must name the trust stores in its Needs, or a change of the
// list's order would quietly leave it with nothing.
func TestUsersOfTheTrustStoresSayTheyNeedThem(t *testing.T) {
	files, err := filepath.Glob("*/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source found: %v", err)
	}
	users := map[string]bool{}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(source), "truststore.Pool(") {
			users[filepath.Base(filepath.Dir(path))] = true
		}
	}
	for name := range users {
		files, _ := filepath.Glob(name + "/*.go")
		says := slices.ContainsFunc(files, func(path string) bool {
			source, _ := os.ReadFile(path)
			return regexp.MustCompile(`(?s)Needs\(\) \[\]string \{[^}]*collecting\.TrustStores`).Match(source)
		})
		if !says {
			t.Errorf("collector %s uses truststore.Pool, but does not say in Needs that it needs the trust stores", name)
		}
	}
	if len(users) < 2 {
		t.Errorf("found %d users of the trust stores' pool, expected 2: is this test looking in the right folder?", len(users))
	}
}
