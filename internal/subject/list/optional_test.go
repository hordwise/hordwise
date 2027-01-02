package list

// A safety net for the optional interfaces of package subject.
//
// The shared code asks each subject whether it also does something more
// ("subject.Showing?") and passes over one that does not. A method with a
// misspelt name or a changed parameter therefore means "no", and the
// feature is gone from the reports without an error. Two things guard
// against that:
//
//   - beside each subject, a line such as "var _ subject.Showing =
//     Subject{}", which does not compile if the method no longer matches;
//   - the table in this test, which says what every subject offers, so that
//     a removed method, or a new subject with such a line forgotten, is seen
//     as well.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/subject"
)

// offers says whether a subject meets an interface.
type offers struct {
	name string
	asks func(s any) bool
}

// meets makes an offers for the interface T.
func meets[T any](name string) offers {
	return offers{name, func(s any) bool { _, ok := s.(T); return ok }}
}

// The optional interfaces the shared code asks each kind of subject for. A
// new one in package subject is added here too. They are listed by kind
// because not every kind is asked for each.
var (
	serverOptions = []offers{
		meets[subject.Embedding]("Embedding"),
		meets[subject.Certificated]("Certificated"),
		meets[subject.Conditional]("Conditional"),
		meets[subject.Ranked]("Ranked"),
		meets[subject.ServerOrdered]("ServerOrdered"),
		meets[subject.OwnProtocol]("OwnProtocol"),
	}
	clientOptions = []offers{
		meets[subject.Ranked]("Ranked"),
	}
	hostOptions = []offers{
		meets[subject.Sectioned]("Sectioned"),
		meets[subject.Split]("Split"),
		meets[subject.Placed]("Placed"),
		meets[subject.Described]("Described"),
		meets[subject.Showing]("Showing"),
		meets[subject.Concluding]("Concluding"),
		meets[subject.Stacked]("Stacked"),
		meets[subject.Tabled]("Tabled"),
		meets[subject.Referring]("Referring"),
		meets[subject.Rooting]("Rooting"),
		meets[subject.Answering]("Answering"),
		meets[subject.Able]("Able"),
	}
	finderOptions = []offers{
		meets[subject.Sectioned]("Sectioned"),
		meets[subject.Placed]("Placed"),
		meets[subject.Described]("Described"),
		meets[subject.Showing]("Showing"),
		meets[subject.Stacked]("Stacked"),
		meets[subject.Drawn]("Drawn"),
		meets[subject.Tabled]("Tabled"),
		meets[subject.Providing]("Providing"),
		meets[subject.Crowded]("Crowded"),
		meets[subject.Referring]("Referring"),
		meets[subject.Replacing]("Replacing"),
		meets[subject.Answering]("Answering"),
		meets[subject.Able]("Able"),
	}
)

// offered is what each subject offers, by its name. When a subject gains or
// loses one on purpose, change its line; if this test fails and nothing was
// meant to change, a method has been renamed or its parameters have.
var offered = map[string]map[string][]string{
	"servers": {
		"vnc":          {"Embedding", "OwnProtocol"},
		"mssql_strict": {"Embedding", "Certificated", "Conditional", "Ranked", "ServerOrdered"},
		"tls":          {"Certificated", "Ranked", "ServerOrdered"},
		"ssh":          {"Ranked", "OwnProtocol"},
		"ike":          {"Ranked", "OwnProtocol"},
		"oracle":       {"OwnProtocol"},
		"pptp":         {"OwnProtocol"},
		"smb":          {"OwnProtocol"},
		"spice":        {"OwnProtocol"},
		"rustdesk":     {"OwnProtocol"},
		"citrix":       {"OwnProtocol"},
		"rdp":          {"Embedding", "OwnProtocol"},
	},
	"clients": {
		"tls": {"Ranked"},
		"ssh": {"Ranked"},
		"ike": {"Ranked"},
	},
	"hosts": {
		"packages":             {"Sectioned", "Placed", "Referring"},
		"signing_keys":         {"Split", "Placed", "Showing", "Referring"},
		"trust_stores":         {"Sectioned", "Placed", "Showing", "Rooting"},
		"disk":                 {"Sectioned", "Placed", "Showing"},
		"tang_server":          {"Sectioned", "Placed", "Showing"},
		"crypto_policy":        {"Split", "Described", "Showing"},
		"openssh_server":       {"Sectioned", "Described", "Showing", "Concluding", "Stacked", "Tabled"},
		"openssh_client":       {"Sectioned", "Described", "Showing", "Stacked", "Tabled"},
		"tls_stacks":           {},
		"ssh_stacks":           {},
		"vpn":                  {"Sectioned", "Showing", "Concluding", "Stacked", "Answering"},
		"schannel":             {"Sectioned", "Showing", "Stacked", "Tabled"},
		"dotnet_framework":     {"Sectioned", "Described", "Stacked"},
		"kerberos":             {"Sectioned", "Showing"},
		"smb":                  {"Sectioned", "Showing"},
		"rdp":                  {"Sectioned", "Showing"},
		"citrix":               {"Sectioned", "Showing"},
		"radius":               {"Sectioned", "Showing"},
		"rustdesk":             {"Sectioned", "Showing"},
		"winhttp":              {"Stacked"},
		"macos_tls":            {"Stacked"},
		"services":             {"Sectioned", "Showing", "Concluding", "Tabled"},
		"service_settings":     {"Sectioned", "Showing", "Stacked", "Tabled", "Referring"},
		"openssl_settings":     {"Described", "Showing", "Stacked", "Tabled"},
		"gnutls_settings":      {"Described", "Showing", "Stacked", "Tabled"},
		"nodejs":               {"Described", "Showing", "Stacked"},
		"windows_crypto":       {"Sectioned", "Able"},
		"machine_certificates": {"Sectioned", "Showing", "Answering"},
		"certificate_files":    {"Sectioned", "Placed", "Showing", "Referring"},
		"encryption_keys":      {"Sectioned", "Placed", "Showing"},
	},
	"finders": {
		"library":               {"Sectioned", "Placed", "Described", "Stacked", "Drawn", "Tabled", "Providing", "Referring", "Replacing", "Answering", "Able"},
		"java":                  {"Sectioned", "Placed", "Stacked", "Drawn", "Tabled", "Providing", "Referring", "Answering", "Able"},
		"java_library":          {"Stacked", "Tabled", "Referring", "Answering", "Able"},
		"dotnet_program":        {"Stacked", "Tabled", "Referring"},
		"openssh_in_containers": {"Sectioned", "Stacked", "Tabled", "Referring"},
		"go_program":            {"Stacked", "Tabled", "Providing", "Crowded", "Referring", "Answering", "Able"},
	},
}

func TestEachSubjectOffersWhatItShould(t *testing.T) {
	check(t, "servers", All().Servers, serverOptions)
	check(t, "clients", All().Clients, clientOptions)
	check(t, "hosts", All().Hosts, hostOptions)
	check(t, "finders", All().Finders, finderOptions)
}

// check compares what each subject of one kind offers with the table, and
// makes sure that every interface is offered by one of them: otherwise the
// shared code asks for something nobody does.
func check[S interface{ Name() string }](t *testing.T, kind string, subjects []S, options []offers) {
	t.Helper()
	used := map[string]bool{}
	for _, s := range subjects {
		got := []string{}
		for _, option := range options {
			if option.asks(s) {
				got = append(got, option.name)
				used[option.name] = true
			}
		}
		want, listed := offered[kind][s.Name()]
		if !listed {
			t.Errorf("%s: %q is not in the table of this test: add it, with %q", kind, s.Name(), got)
			continue
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q offers %q, but should offer %q", kind, s.Name(), got, want)
		}
	}
	for _, option := range options {
		// Only a finder needs Showing to be possible: none uses it today.
		if !used[option.name] && !(kind == "finders" && option.name == "Showing") {
			t.Errorf("%s: no subject offers %s", kind, option.name)
		}
	}
}

// TestEveryOptionalInterfaceIsInTheTable reads the program's source for the
// interfaces it asks subjects for, x.(subject.Showing), so that a new one
// cannot be left out of the lists above.
func TestEveryOptionalInterfaceIsInTheTable(t *testing.T) {
	listed := map[string]bool{}
	for _, options := range [][]offers{serverOptions, clientOptions, hostOptions, finderOptions} {
		for _, option := range options {
			listed[option.name] = true
		}
	}
	asked := regexp.MustCompile(`\.\((?:subject\.)?([A-Z]\w+)\)`) // not T, a type parameter
	seen := 0
	err := filepath.WalkDir("../..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// Outside package subject the name must be the package's.
		inSubject := filepath.Base(filepath.Dir(path)) == "subject"
		for _, match := range asked.FindAllStringSubmatch(string(source), -1) {
			if !inSubject && !strings.Contains(match[0], "subject.") {
				continue
			}
			seen++
			if !listed[match[1]] {
				t.Errorf("%s asks for subject.%s, which this test does not have: add it to the lists above", path, match[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 20 {
		t.Errorf("found only %d places that ask a subject for more: is this test looking in the right folder?", seen)
	}
}
