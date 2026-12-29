package main

// These tests read a results file of real scans (internal/data/results/testdata,
// see the README there) as "dernspur report" does, in every format it offers,
// and check the answers.

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/results"
	"github.com/dernspur/dernspur/internal/judge/estate"
	"github.com/dernspur/dernspur/internal/judge/policy"
	"github.com/dernspur/dernspur/internal/subject/list"
)

// sampleResults has two servers, a client, a machine and a target that could not
// be scanned. One of the servers has HTTP/3 too.
const sampleResults = "../../internal/data/results/testdata/sample.jsonl"

// readSample gives the newest results of the sample file, judged by the
// built-in policy.
func readSample(t *testing.T) (servers, clients, hosts []results.Record, failed []string) {
	t.Helper()
	records, warnings, err := results.Read(sampleResults)
	if err != nil || len(warnings) > 0 {
		t.Fatalf("reading: error %v, warnings %v", err, warnings)
	}
	servers, clients, hosts, failed = results.Latest(records)
	judgeRecords(servers, clients, hosts, policy.Default(list.All())) // as dernspur report does
	return servers, clients, hosts, failed
}

// TestSampleAnswers checks each item's name and post-quantum answer. The addresses
// are private and no site was given, so each server is named with the machine that
// scanned it. The web server refuses a QUIC connection with no host name, so the
// line that its HTTP/3 has of its own says Unknown.
func TestSampleAnswers(t *testing.T) {
	servers, clients, hosts, failed := readSample(t)
	report := estate.Build(list.All(), servers, clients, hosts, failed, sampleResults)
	checkAnswers(t, "server", report.Services, map[string]string{
		"172.28.135.60:443 (scanned from localhost.localdomain)":           estate.Yes,
		"172.28.135.60:443 over QUIC (scanned from localhost.localdomain)": estate.Unknown,
		"172.28.135.80:22 (scanned from localhost.localdomain)":            estate.Yes,
	})
	checkAnswers(t, "machine", report.Machines, map[string]string{"localhost.localdomain": estate.Partly})
	checkAnswers(t, "client", report.Clients, map[string]string{"client 127.0.0.1 (connected to localhost.localdomain, port 18443)": estate.Yes})
	if want := "127.0.0.1:9 (scanned from localhost.localdomain on "; len(report.NotScanned) != 1 || !strings.Contains(report.NotScanned[0], want) {
		t.Errorf("not scanned = %q, want one line with %q", report.NotScanned, want)
	}
	// A machine's TLS and SSH answers come from what was found when it was
	// scanned; check that they are read.
	for _, machine := range report.Machines {
		if machine.AnswerFor(machinereport.AnswerTLS) == "" || machine.AnswerFor(machinereport.AnswerSSH) == "" {
			t.Errorf("machine %s: %+v, want TLS and SSH answered", machine.Name, machine.Answers)
		}
	}
}

// TestSampleInEveryFormat checks that every format of dernspur report can be
// written, is well formed, and names every item.
func TestSampleInEveryFormat(t *testing.T) {
	servers, clients, hosts, failed := readSample(t)
	report := estate.Build(list.All(), servers, clients, hosts, failed, sampleResults)
	for _, format := range []string{"text", "markdown", "html", "csv", "json", "cbom"} {
		var out bytes.Buffer
		if err := writeFromResults(&out, servers, clients, hosts, failed, sampleResults, false, format, false, policy.Default(list.All())); err != nil {
			t.Errorf("report as %s: %v", format, err)
			continue
		}
		checkWellFormed(t, format, out.Bytes())
		if format != formatCSV {
			var full bytes.Buffer
			if err := writeFromResults(&full, servers, clients, hosts, failed, sampleResults, true, format, false, policy.Default(list.All())); err != nil {
				t.Errorf("--full as %s: %v", format, err)
			} else {
				checkWellFormed(t, format, full.Bytes())
			}
		}
		for _, item := range slices.Concat(report.Services, report.Machines, report.Clients) {
			// A CBOM names an HTTP/3 service in its own way, inside the entry
			// of the web server, and has nothing of one that did not answer.
			if format == formatCBOM && strings.Contains(item.Name, " over QUIC") {
				continue
			}
			// The list of clients does not say that each is a client.
			name := strings.TrimPrefix(item.Name, "client ")
			// The text report wraps a long name, so look for its words.
			want := []string{name}
			if format == formatText {
				want = strings.Fields(name)
			}
			// A web page marks where a long name may wrap.
			page := strings.ReplaceAll(out.String(), "<wbr>", "")
			for _, words := range want {
				if !strings.Contains(page, words) {
					t.Errorf("report as %s does not name %s", format, name)
					break
				}
			}
		}
	}
}

// checkAnswers compares each item's answer with the one wanted, and checks
// there are no others.
func checkAnswers(t *testing.T, kind string, items []estate.Item, want map[string]string) {
	t.Helper()
	if len(items) != len(want) {
		t.Errorf("%d %ss, want %d", len(items), kind, len(want))
	}
	for _, item := range items {
		answer, known := want[item.Name]
		switch {
		case !known:
			t.Errorf("unexpected %s %q", kind, item.Name)
		case item.Answer != answer:
			t.Errorf("%s %s: answer %q, want %q", kind, item.Name, item.Answer, answer)
		}
	}
}

// checkWellFormed checks that the formats other programs read can be read:
// JSON parses, and CSV rows all have the header's number of columns.
func checkWellFormed(t *testing.T, format string, out []byte) {
	t.Helper()
	switch format {
	case "json", "cbom":
		// JSON reports can be JSON Lines: one object after another.
		for decoder := json.NewDecoder(bytes.NewReader(out)); decoder.More(); {
			var parsed map[string]any
			if err := decoder.Decode(&parsed); err != nil {
				t.Errorf("report as %s is not valid JSON: %v", format, err)
				return
			}
		}
	case "csv":
		if _, err := csv.NewReader(bytes.NewReader(out)).ReadAll(); err != nil {
			t.Errorf("report as csv cannot be read back: %v", err)
		}
	}
}

// TestSampleIsJudged checks that reading a results file judges all three kinds
// of record: a record holds facts only, so before that none has a verdict.
func TestSampleIsJudged(t *testing.T) {
	records, _, err := results.Read(sampleResults)
	if err != nil {
		t.Fatal(err)
	}
	servers, clients, hosts, _ := results.Latest(records)
	if servers[0].Service.Verdicts != nil || clients[0].Client.Verdicts != nil || hosts[0].Machine.Verdicts != nil {
		t.Error("a record that was only read has verdicts")
	}
	servers, clients, hosts, _ = readSample(t)
	for _, record := range servers {
		if record.Service.Verdicts == nil {
			t.Errorf("server %s was not judged", record.Service.Target.Host)
		}
	}
	if clients[0].Client.Verdicts == nil || hosts[0].Machine.Verdicts == nil {
		t.Error("the client or the machine was not judged")
	}
}

// TestSampleByName checks "report FILE --name NAME": each server, client and
// machine can be asked for by name, in every format a scan has, and the answer is
// well formed.
func TestSampleByName(t *testing.T) {
	servers, clients, hosts, _ := readSample(t)
	for _, record := range slices.Concat(servers, clients, hosts) {
		name := results.Names(record)[0]
		for _, format := range scanFormats {
			var out bytes.Buffer
			if err := printNamedResults(&out, servers, clients, hosts, name, format, false, policy.Default(list.All())); err != nil {
				t.Errorf("--name %q as %s: %v", name, format, err)
				continue
			}
			checkWellFormed(t, format, out.Bytes())
		}
	}
	// An unknown name is an error that lists what there is.
	err := printNamedResults(&bytes.Buffer{}, nil, nil, nil, "nosuch", formatText, false, policy.Default(list.All()))
	if err == nil {
		t.Error("an unknown name should be an error")
	}
}

// A file with nothing that can be read says why, and what to do.
func TestResultsOfAnOlderVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.jsonl")
	// There is no format before 1, so 0 stands in for one.
	line := `{"record":"machine","format":0,"dernspur_version":"v0.0.9","machine_report":{}}` + "\n"
	if err := os.WriteFile(path, []byte(line+line), 0o600); err != nil {
		t.Fatal(err)
	}
	o := runAll(t, "report", path)
	if o.code != 1 {
		t.Errorf("exit code %d, want 1", o.code)
	}
	wantAll(t, "older results", o.message, "were skipped, as an older version of Dernspur saved them (lines 1 and 2). To see the results, scan those services and machines again",
		"has no results that this version of Dernspur can read")

	// JSON Lines from another program are not taken for results.
	if err := os.WriteFile(path, []byte(`{"record":"machine","format":4,"machine_report":{}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o = runAll(t, "report", path)
	if o.code != 1 {
		t.Errorf("another program's file: exit code %d, want 1", o.code)
	}
	wantAll(t, "another program's file", o.message, "was skipped, as it is damaged or is not a Dernspur result (line 1)")
}
