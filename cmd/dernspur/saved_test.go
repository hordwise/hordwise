package main

// The commands that work from a results file: what they say, and which of its
// results they take.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/scalar"
	"github.com/dernspur/dernspur/internal/data/results"
)

// siteResults makes a results file with two servers, a client and a machine
// on one network, and a server on another, and gives its path.
func siteResults(t *testing.T) string {
	t.Helper()
	records, _, err := results.Read(sampleResults)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sites.jsonl")
	add := func(record results.Record, site string) {
		record.Site = site
		if err := results.Append(path, record); err != nil {
			t.Fatal(err)
		}
	}
	for _, record := range records {
		if record.Kind == results.KindService || record.Kind == results.KindClient || record.Kind == results.KindMachine {
			add(record, "london")
		}
	}
	for _, record := range records {
		if record.Kind == results.KindService {
			other := *record.Service
			other.Target.Host, other.Target.Port = "paris.example", scalar.Port(443)
			other.QUICScan = nil
			record.Service = &other
			add(record, "paris")
			break
		}
	}
	return path
}

func TestReportOnOneSite(t *testing.T) {
	path := siteResults(t)
	o := runAll(t, "report", path)
	wantAll(t, "what the file holds", o.message, "This report uses the newest for each of 3 services, 1 client and 1 machine.")
	wantAll(t, "everything", o.out, "paris.example", "172.28.135.80")

	o = runAll(t, "report", path, "--site", "london")
	wantAll(t, "london", o.message, "(site london)", "This report uses the newest for each of 2 services, 1 client and 1 machine.")
	wantNone(t, "london", o.out, "paris.example")

	// The one result of a site is given in full.
	o = runAll(t, "report", path, "--site", "paris")
	wantAll(t, "paris", o.message, "This is a full report, as there is only one result to show.")
	wantAll(t, "paris", o.out, "DERNSPUR SERVICE REPORT\n", "paris.example")

	if o = runAll(t, "report", path, "--site", "nowhere"); o.code != 1 || !strings.Contains(o.message, `has no results for the site "nowhere"`) {
		t.Errorf("no such site: %d, %q", o.code, o.message)
	}
}

// A name that fits several results gives them all: as one page or CBOM, or
// one after another.
func TestReportByNameOfSeveral(t *testing.T) {
	path := filepath.Join(t.TempDir(), "twice.jsonl")
	records, _, err := results.Read(siteResults(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"one", "two"} {
		for _, record := range records {
			if record.Kind == results.KindService && record.Service.Target.Host == "paris.example" || record.Kind == results.KindMachine {
				record.Site = site
				if err := results.Append(path, record); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	report := func(format string, extra ...string) outcome {
		return runAll(t, append([]string{"report", path, "--name", "paris.example", "--format", format}, extra...)...)
	}
	if o := report("text"); strings.Count(o.out, "DERNSPUR SERVICE REPORT\n") != 2 || !strings.Contains(o.out, "\n\nDERNSPUR SERVICE REPORT\n") {
		t.Errorf("text: %.300s", o.out)
	}
	if o := report("json"); strings.Count(o.out, "\n") != 2 || len(jsonLines(t, o.out)) != 2 {
		t.Errorf("json: %.300s", o.out)
	}
	if o := report("html"); strings.Count(o.out, "<!DOCTYPE html>") != 1 || strings.Count(o.out, `id="part-`) != 2 {
		t.Errorf("html: %.300s", o.out)
	}
	if o := report("markdown"); strings.Count(o.out, "\n# paris.example") != 2 {
		t.Errorf("markdown: %.300s", o.out)
	}
	if o := report("cbom"); strings.Count(o.out, `"bomFormat"`) != 1 || strings.Count(o.out, "\n") < 20 {
		t.Errorf("cbom: %.300s", o.out)
	}
	if o := report("cbom", "--compact"); strings.Count(o.out, "\n") != 1 {
		t.Errorf("cbom --compact: %.300s", o.out)
	}

	// Machines cannot share a page.
	machine := "localhost.localdomain"
	if o := runAll(t, "report", path, "--name", machine, "--format", "html"); o.code != 1 || !strings.Contains(o.message, "names 2 results, one of them a machine") {
		t.Errorf("machines: %d, %q", o.code, o.message)
	}
	if o := runAll(t, "report", path, "--name", machine); strings.Count(o.out, "DERNSPUR MACHINE REPORT\n") != 2 {
		t.Errorf("machines as text: %.300s", o.out)
	}
}

// The files a report is saved to on a screen are named for what they hold.
func TestReportFilesAreNamed(t *testing.T) {
	path := siteResults(t)
	t.Chdir(t.TempDir())
	atScreen(t, true)
	for _, c := range []struct{ args, want string }{
		{"", "readiness.html"},
		{"--site paris", "paris.example-443.html"},
		{"--name 172.28.135.80", "172.28.135.80.html"},
	} {
		o := runAll(t, append([]string{"report", path, "--format", "html"}, strings.Fields(c.args)...)...)
		if _, err := os.Stat(c.want); err != nil || o.out != "" {
			t.Errorf("%q: %v; %s", c.args, err, o.message)
		}
	}
	for _, c := range []struct {
		kind, want string
	}{{results.KindClient, "client 127.0.0.1"}, {results.KindMachine, "localhost.localdomain"}} {
		records, _, err := results.Read(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if record.Kind == c.kind && recordName(record) != c.want {
				t.Errorf("%s: %q, want %q", c.kind, recordName(record), c.want)
			}
		}
	}
}

// A file with no line that can be read is one error, without a warning about its lines.
func TestDamagedResults(t *testing.T) {
	mine := filepath.Join(t.TempDir(), "mine.json")
	if err := os.WriteFile(mine, []byte(`{"name": "Mine", "extends": "strict"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "damaged.jsonl")
	if err := os.WriteFile(path, []byte("{\"record\":\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"report", path}, {"policy", "check", mine, path}} {
		if o := runAll(t, args...); o.code != 1 || strings.Contains(o.message, "warning: ") || !strings.Contains(o.message, "error: "+path+" has no Dernspur results. It may be another kind of file, or damaged.") {
			t.Errorf("%v: %d, %q", args, o.code, o.message)
		}
	}
	empty := filepath.Join(t.TempDir(), "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"report", empty}, {"policy", "check", mine, empty}} {
		if o := runAll(t, args...); o.code != 1 || !strings.Contains(o.message, "has no results in it") {
			t.Errorf("%v: %d, %q", args, o.code, o.message)
		}
	}
}

func TestPolicyCommands(t *testing.T) {
	path := siteResults(t)
	standard, strict := runDernspur(t, "policy", "write"), runDernspur(t, "policy", "write", "strict")
	if standard != runDernspur(t, "policy", "write", "standard") || strict == standard || !strings.Contains(strict, "{") {
		t.Error("policy write does not give the policy named")
	}
	if help := runDernspur(t, "policy"); !strings.Contains(help, "check") {
		t.Errorf("policy alone should give its help: %s", help)
	}

	folder := t.TempDir()
	write := func(name, text string) string {
		file := filepath.Join(folder, name)
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	// One rule that decides something in every scan here, and one that cannot.
	mine := write("mine.json", `{"format": 1, "name": "Mine", "version": "1", "extends": "standard", "primitives": {
		"X25519": {"classification": "compliant"}, "Frodo-9999": {"classification": "non-compliant", "reason": "made up"}}}`)
	o := runAll(t, "policy", "check", mine, path)
	if o.code != 0 {
		t.Fatalf("exit code %d: %s", o.code, o.message)
	}
	wantAll(t, "policy check", o.out, "Checked "+mine+" against the newest results in "+path+", for 3 services, 1 client and 1 machine.\n",
		"mine.json were checked, not those of the standard policy that it extends.\n\n1 rule did not affect any of these results:\n", `Frodo-9999, under "primitives"`, "This can be because a name is misspelt")
	wantNone(t, "policy check", o.out, "  X25519,")
	o = runAll(t, "policy", "check", mine, path, "--site", "paris")
	wantAll(t, "policy check of a site", o.out, ", for 1 service.\n")

	used := write("used.json", `{"format": 1, "name": "Used", "version": "1", "extends": "standard", "primitives": {"X25519": {"classification": "compliant"}}}`)
	o = runAll(t, "policy", "check", used, path)
	wantAll(t, "a policy in use", o.out, "Every rule affected at least one of these results.")
}

// Every command that writes a report judges it with the policy asked for.
func TestPolicyIsAppliedEverywhere(t *testing.T) {
	path := siteResults(t)
	madeUpScans(t)
	folder := t.TempDir()
	t.Chdir(folder)
	const reason = "refused by the made-up policy"
	mine := filepath.Join(folder, "mine.json")
	if err := os.WriteFile(mine, []byte(`{"format": 1, "name": "Mine", "version": "1", "extends": "standard", "primitives": {
		"X25519": {"classification": "non-compliant", "reason": "`+reason+`"}, "P-256": {"classification": "non-compliant", "reason": "`+reason+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"one server":        {"scan", "web.example", "443", "--full", "--no-save"},
		"a list":            {"scan", "--targets", listOf(t, "a.example 443", "b.example 443"), "--format", "json", "--no-save"},
		"a result by name":  {"report", path, "--name", "paris.example"},
		"a file of one":     {"report", path, "--site", "paris"},
		"every full report": {"report", path, "--full"},
	} {
		o := runAll(t, append(args, "--policy", mine)...)
		if o.code != 0 || !strings.Contains(o.out, reason) {
			t.Errorf("%s: exit code %d, %q is not in %.400q (%s)", name, o.code, reason, o.out, o.message)
		}
		// And not without it, so that the words come from the policy.
		wantNone(t, name, runAll(t, args...).out, reason)
	}
	if o := listenFor(t, "1", 1, "--full", "--no-save", "--policy", mine); !strings.Contains(o.out, reason) {
		t.Errorf("a client: %.400q (%s)", o.out, o.message)
	}
}
