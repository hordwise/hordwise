package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/servicereport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/data/report/tlsreport"
	"github.com/dernspur/dernspur/internal/judge"
	"github.com/dernspur/dernspur/internal/judge/policy"
	"github.com/dernspur/dernspur/internal/render/output"
	"github.com/dernspur/dernspur/internal/subject/list"
)

// An old copy that programs still run is judged by what it is, and not by the
// new file, which can be at the same path.
func TestOldCopyIsJudged(t *testing.T) {
	const path = "/usr/lib/libcrypto.so.3"
	for name, c := range map[string]struct {
		onDisk, running  string // versions
		verdict, newFile string // the cells of the two rows
	}{
		"older":    {"3.5.10", "3.0.2", "non-compliant", "compliant"},
		"newer":    {"3.0.2", "3.5.9", "compliant", "non-compliant"},
		"not read": {"3.5.10", "", "not assessed", "compliant"},
	} {
		old := machinereport.ReplacedLibrary{Path: path, Programs: []string{"nginx"}}
		title := "OpenSSL (old copy, still running)"
		if c.running != "" {
			old.Name, old.Version = "OpenSSL", c.running
			title = "OpenSSL " + c.running + " (old copy, still running)"
		}
		report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
			Libraries:      []softwarereport.Library{{Name: "OpenSSL", UpstreamVersion: c.onDisk, Path: path}},
			Running:        &machinereport.RunningPrograms{Complete: true, Replaced: []machinereport.ReplacedLibrary{old}},
			ReadinessFacts: &machinereport.ReadinessFacts{Files: []machinereport.FileUse{{Path: path, Programs: []string{"nginx"}}}},
			DiskSearch:     &machinereport.DiskSearch{}, Problems: []string{}}
		judge.Host(list.All(), policy.Default(list.All()), report)

		var page strings.Builder
		if err := output.WriteHostMarkdown(list.All(), &page, report); err != nil {
			t.Fatal(err)
		}
		for row, want := range map[string]string{title: c.verdict, "OpenSSL " + c.onDisk: c.newFile} {
			if got := complianceOf(page.String(), row); got != want {
				t.Errorf("%s: %s is %q, want %q", name, row, got, want)
			}
		}
		if strings.Contains(strings.ToLower(page.String()), "other non-compliant") {
			t.Errorf("%s: the finding is listed again, though a row shows it:\n%s", name, page.String())
		}
		item := "Library: OpenSSL " + c.running + " (old copy, still running, " + path + ")"
		found := slices.ContainsFunc(report.Verdicts.NonCompliant.Lines(), func(line string) bool { return strings.HasPrefix(line, item) })
		if found != (c.verdict == "non-compliant") {
			t.Errorf("%s: %q in the findings: %v\n%s", name, item, found, strings.Join(report.Verdicts.NonCompliant.Lines(), "\n"))
		}
	}
}

// complianceOf is the POLICY COMPLIANCE cell of a software row, without its mark.
func complianceOf(markdown, name string) string {
	for _, line := range strings.Split(markdown, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) > 5 && strings.TrimSpace(cells[1]) == name {
			words := strings.TrimLeft(cells[5], "✅❌⚠️ ")
			verdict, _, _ := strings.Cut(words, " (")
			return strings.Trim(verdict, " *")
		}
	}
	return "(no row)"
}

// Each service that answered is judged on all that it accepted: a weak key
// establishment method alone makes it non-compliant.
func TestServicesAreJudged(t *testing.T) {
	const good, weak, secure, old = "X25519MLKEM768", "ffdhe1024", "ecdsa_secp256r1_sha256", "ecdsa_sha1"
	service := func(port int, group, primitive, scheme, hash string) servicereport.Service {
		return servicereport.Service{Port: port, Programs: []string{"nginx"}, TLS: &tlsreport.Report{
			ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true, Primitives: []string{"TLS-1.3"}}},
			KeyEstablishment: tlsreport.KeyEstablishmentReport{TLS13GroupsPreference: tlsreport.PreferenceServer, TLS13Groups: []tlsreport.GroupReport{
				{Name: good, Primitives: []string{"X25519", "ML-KEM-768"}}, {Name: group, Primitives: []string{primitive}}}},
			SignatureSchemes: tlsreport.SignatureReport{TLS13: []tlsreport.SchemeReport{{Name: scheme, Primitives: []string{"ECDSA", "P-256", hash}}}},
		}}
	}
	report := &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
		ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
			service(443, "x25519", "X25519", secure, "SHA-256"), service(444, weak, "FFDH-1024", secure, "SHA-256"), service(445, "x25519", "X25519", old, "SHA-1")}},
		ReadinessFacts: &machinereport.ReadinessFacts{},
		DiskSearch:     &machinereport.DiskSearch{}, Problems: []string{}}
	judge.Host(list.All(), policy.Default(list.All()), report)

	var page strings.Builder
	if err := output.WriteHostMarkdown(list.All(), &page, report); err != nil {
		t.Fatal(err)
	}
	for row, want := range map[string]string{"nginx on port 443": "compliant", "nginx on port 444": "non-compliant", "nginx on port 445": "non-compliant"} {
		if got := complianceOf(page.String(), row); got != want {
			t.Errorf("%s is %q, want %q\n%s", row, got, want, page.String())
		}
	}
	if strings.Contains(strings.ToLower(page.String()), "other non-compliant") {
		t.Error("the findings are listed again, outside the services' section")
	}
}
