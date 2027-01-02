package jsonreport

// The tests in this file read a sample of the results that each published release wrote
// (internal/data/results/testdata/releases, see the README there). People keep results
// for years, and every later version must read them, and answer from them, as well as
// the version that wrote them did.
//
// A sample is never changed or made again. If a test here fails, it is the program that
// needs changing, except for the answers: see TestReleasesKeepTheirAnswers.

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/judge"
	"github.com/hordwise/hordwise/internal/judge/estate"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/subject/list"
)

const (
	samplesFolder  = "../../data/results/testdata/releases"
	sampleEnding   = ".jsonl.gz"
	releasesFolder = "../../../docs/releases" // a page for each release
)

// sample is one release's sample: its lines as they were written, and the records that
// this version reads from them.
type sample struct {
	release string
	lines   [][]byte
	records []results.Record
}

// readSamples reads every sample. It fails if this version skips a line or warns of one.
func readSamples(t *testing.T) []sample {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(samplesFolder, "*"+sampleEnding))
	if err != nil || len(files) == 0 {
		t.Fatalf("no samples in %s: %v", samplesFolder, err)
	}
	samples := []sample{}
	for _, file := range files {
		s := sample{release: strings.TrimSuffix(filepath.Base(file), sampleEnding)}
		text := unzip(t, file)
		s.lines = bytes.Split(bytes.TrimSpace(text), []byte("\n"))

		// Through a file, to read it just as "hordwise report" does.
		plain := filepath.Join(t.TempDir(), s.release+".jsonl")
		if err := os.WriteFile(plain, text, 0o600); err != nil {
			t.Fatal(err)
		}
		var warnings []string
		s.records, warnings, err = results.Read(plain)
		if err != nil || len(warnings) > 0 || len(s.records) != len(s.lines) {
			t.Fatalf("%s: read %d of %d records, warnings %q, error %v", s.release, len(s.records), len(s.lines), warnings, err)
		}
		samples = append(samples, s)
	}
	return samples
}

func unzip(t *testing.T, name string) []byte {
	t.Helper()
	file, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	text, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return text
}

// decode gives a line of JSON as maps and lists.
func decode(t *testing.T, line []byte) any {
	t.Helper()
	var value any
	if err := json.Unmarshal(line, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

// TestReleasesAreReadWhole reads each record and writes it again: every field of the
// original must still be there, with its value. New fields may have joined them.
func TestReleasesAreReadWhole(t *testing.T) {
	for _, s := range readSamples(t) {
		for i, record := range s.records {
			again, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			for _, problem := range lost(decode(t, s.lines[i]), decode(t, again), "record") {
				t.Errorf("%s, line %d: %s", s.release, i+1, problem)
			}
		}
	}
}

// lost lists what is in the value before and is missing from, or different in, now.
func lost(before, now any, where string) []string {
	problems := []string{}
	switch was := before.(type) {
	case map[string]any:
		is, ok := now.(map[string]any)
		if !ok {
			break
		}
		for name, value := range was {
			if other, ok := is[name]; ok {
				problems = append(problems, lost(value, other, where+"."+name)...)
			} else {
				problems = append(problems, where+"."+name+" was lost")
			}
		}
		slices.Sort(problems)
		return problems
	case []any:
		is, ok := now.([]any)
		if !ok || len(is) != len(was) {
			break
		}
		for i := range was {
			problems = append(problems, lost(was[i], is[i], fmt.Sprintf("%s[%d]", where, i))...)
		}
		return problems
	}
	if !reflect.DeepEqual(before, now) {
		problems = append(problems, fmt.Sprintf("%s was %.80v and is now %.80v", where, before, now))
	}
	return problems
}

// TestReleasesMatchTheSchema checks the lines as they were written against the published
// schema, which promises to describe every record of its format.
func TestReleasesMatchTheSchema(t *testing.T) {
	schema := publishedSchema()
	for _, s := range readSamples(t) {
		for i, line := range s.lines {
			// Not the words: a later version may have another one in place of an old one.
			problems := checker{schema["$defs"].(node), false}.check(schema, decode(t, line), "record")
			slices.Sort(problems)
			for _, problem := range problems {
				t.Errorf("%s, line %d: %s", s.release, i+1, problem)
			}
		}
	}
}

// TestReleasesKeepTheirAnswers judges each sample with the built-in policy and compares the
// main answers with those in RELEASE.answers.txt, beside it. This is the only test here that
// sees a field keep its name and change its meaning.
//
// Hordwise's rules do improve, and old results are then answered better. If that is why this
// fails, write the answers again and read every difference before committing it:
//
//	go test ./internal/render/jsonreport -run TestReleasesKeepTheirAnswers -update
func TestReleasesKeepTheirAnswers(t *testing.T) {
	for _, s := range readSamples(t) {
		got := answers(s.records)
		name := filepath.Join(samplesFolder, s.release+".answers.txt")
		if *update {
			if err := os.WriteFile(name, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if got == string(want) {
			continue
		}
		before, now := strings.Split(string(want), "\n"), strings.Split(got, "\n")
		for _, line := range before {
			if !slices.Contains(now, line) {
				t.Errorf("%s: no longer says: %s", s.release, line)
			}
		}
		for _, line := range now {
			if !slices.Contains(before, line) {
				t.Errorf("%s: now says: %s", s.release, line)
			}
		}
	}
}

// answers gives what Hordwise says about the records, one answer to a line: the main answers,
// as the overview of a results file has them, and then how many things of each kind the policy
// accepts and refuses. The counts notice what the main answers do not, such as a TLS version
// that is no longer seen as accepted beside another that is.
func answers(records []results.Record) string {
	pol := policy.Default(list.All())
	services, clients, machines, failed := results.Latest(records)
	for _, record := range services {
		judge.Server(pol, record.Service)
	}
	for _, record := range clients {
		judge.Client(pol, record.Client)
	}
	for _, record := range machines {
		judge.Host(list.All(), pol, record.Machine)
	}
	report := estate.Build(list.All(), services, clients, machines, failed, "sample")

	text := &strings.Builder{}
	for _, group := range []struct {
		kind  string
		items []estate.Item
	}{{"service", report.Services}, {"client", report.Clients}, {"machine", report.Machines}, {"image", report.Images}} {
		for _, item := range group.items {
			about := group.kind + " " + item.Name
			if item.Machine != "" {
				about += " on " + item.Machine
			}
			fmt.Fprintf(text, "%s: post-quantum %s\n", about, item.Answer)
			fmt.Fprintf(text, "%s: key establishment %s\n", about, item.Summary.KeyEstablishment.State)
			if state := item.Summary.Authentication.State; state != "" { // an image has none
				fmt.Fprintf(text, "%s: authentication %s\n", about, state)
			}
			for _, id := range []string{machinereport.AnswerTLS, machinereport.AnswerSSH, machinereport.AnswerVPN} {
				if answer := item.AnswerFor(id); answer != "" {
					fmt.Fprintf(text, "%s: %s %s\n", about, id, answer)
				}
			}
		}
	}
	fmt.Fprintf(text, "not scanned: %d\n", len(report.NotScanned))

	for _, record := range services {
		about := fmt.Sprintf("service %s:%s", record.Service.Target.Host, record.Service.Target.Port)
		countVerdicts(text, about, record.Service.Verdicts.Subjects)
		if inside := record.Service.QUICScan; inside != nil && inside.Verdicts != nil {
			countVerdicts(text, about+" over QUIC", inside.Verdicts.Subjects)
		}
	}
	for _, record := range clients {
		countVerdicts(text, "client", record.Client.Verdicts.Subjects)
	}
	for _, record := range machines {
		countVerdicts(text, "machine "+record.Machine.Machine.HostName, record.Machine.Verdicts.Subjects)
	}
	return text.String()
}

// countVerdicts writes how many verdicts of each kind there are, by subject and part:
// "machine alma: library/library: 3 non-compliant".
func countVerdicts(text *strings.Builder, about string, subjects map[string]*judgement.Report) {
	counts := map[string]int{}
	for name, verdicts := range subjects {
		for _, item := range verdicts.Items {
			counts[name+"/"+item.Part+": %d "+item.Classification]++
		}
	}
	for _, line := range slices.Sorted(maps.Keys(counts)) {
		fmt.Fprintf(text, "%s: "+line+"\n", about, counts[line])
	}
}

// TestEveryReleaseHasASample: each release with a page in docs/releases has a sample. The
// newest may be without, as its sample is made with the published programs.
func TestEveryReleaseHasASample(t *testing.T) {
	pages, err := filepath.Glob(filepath.Join(releasesFolder, "v*.md"))
	if err != nil || len(pages) == 0 {
		t.Fatalf("no pages in %s: %v", releasesFolder, err)
	}
	releases := []string{}
	for _, page := range pages {
		releases = append(releases, strings.TrimSuffix(filepath.Base(page), ".md"))
	}
	slices.SortFunc(releases, compareReleases)
	for _, release := range releases[:len(releases)-1] {
		if _, err := os.Stat(filepath.Join(samplesFolder, release+sampleEnding)); err != nil {
			t.Errorf("%s has no sample of its results: %v", release, err)
		}
	}
}

// compareReleases orders releases by number, as v0.10.0 comes after v0.9.0.
func compareReleases(a, b string) int {
	numbers := func(release string) []int {
		all := []int{}
		for _, part := range strings.Split(strings.TrimPrefix(release, "v"), ".") {
			number, _ := strconv.Atoi(part)
			all = append(all, number)
		}
		return all
	}
	return slices.Compare(numbers(a), numbers(b))
}

// TestLost tries the comparison itself.
func TestLost(t *testing.T) {
	const before = `{"a": 1, "list": [{"b": "x"}, {"b": null}]}`
	for now, want := range map[string][]string{
		before: {},
		`{"a": 1, "new": true, "list": [{"b": "x", "c": 2}, {"b": null}]}`: {},
		`{"list": [{"b": "x"}, {"b": null}]}`:                              {"record.a was lost"},
		`{"a": 2, "list": [{"b": "x"}, {"b": false}]}`:                     {"record.a was 1 and is now 2", "record.list[1].b was <nil> and is now false"},
		`{"a": 1, "list": [{"b": "x"}]}`:                                   {"record.list was [map[b:x] map[b:<nil>]] and is now [map[b:x]]"},
	} {
		if got := lost(decode(t, []byte(before)), decode(t, []byte(now)), "record"); !slices.Equal(got, want) {
			t.Errorf("%s: %q, not %q", now, got, want)
		}
	}
}
