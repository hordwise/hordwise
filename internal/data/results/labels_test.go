package results

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
)

// TestLabels: what each kind of record is called in a report.
func TestLabels(t *testing.T) {
	serverRecord := func(host, name, protocol, transport, site string) Record {
		report := server(host, "443", "")
		report.Target.Name, report.Protocol, report.Target.Transport = name, protocol, transport
		return NewServiceRecord(report, laptop, site)
	}
	client := NewClientRecord(&netreport.Client{Client: netreport.ClientAddress{IPAddress: "192.0.2.9"}}, laptop, "leeds")
	noNames := NewClientRecord(&netreport.Client{Client: netreport.ClientAddress{IPAddress: "192.0.2.9"}}, Origin{ID: "abc"}, "")
	nobody := NewClientRecord(&netreport.Client{Client: netreport.ClientAddress{IPAddress: "192.0.2.9"}}, Origin{}, "")
	unnamedHost := NewMachineRecord(&machinereport.Report{}, laptop, "leeds")
	for _, c := range []struct {
		record Record
		want   string
	}{
		{serverRecord("a.example", "", netreport.ProtocolTLS, netreport.TransportTCP, ""), "a.example:443"},
		{serverRecord("192.0.2.1", "www.example", netreport.ProtocolTLS, netreport.TransportTCP, "leeds"), "192.0.2.1:443 (www.example) at leeds"},
		{serverRecord("a.example", "", netreport.ProtocolQUIC, "", ""), "a.example:443 over QUIC"},
		{serverRecord("a.example", "", netreport.ProtocolDTLS, "", ""), "a.example:443 over DTLS"},
		{serverRecord("a.example", "", netreport.ProtocolTLS, netreport.TransportUDP, ""), "a.example:443 over UDP"},
		{serverRecord("::1", "", netreport.ProtocolTLS, netreport.TransportTCP, ""), "[::1]:443 (scanned from laptop)"},
		{client, "client 192.0.2.9 at leeds (connected to laptop)"},
		{noNames, "client 192.0.2.9 (connected to machine abc)"},
		{nobody, "client 192.0.2.9 (connected to an unknown machine)"},
		{unnamedHost, "machine laptop at leeds"}, // the machine's own name could not be read
	} {
		if got := Label(c.record); got != c.want {
			t.Errorf("label %q, want %q", got, c.want)
		}
	}
	if _, ok := HTTP3Record(NewErrorRecord("a.example", "443", errors.New("x"), laptop, "")); ok {
		t.Error("a failure was said to have an HTTP/3 service")
	}
}

// TestLatestKeepsTheNewest: the newest record of each server, client and
// machine is kept wherever it is in the file, and the lists have a fixed order.
func TestLatestKeepsTheNewest(t *testing.T) {
	start := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	at := func(r Record, minute int) Record {
		r.SavedAt = start.Add(time.Duration(minute) * time.Minute)
		return r
	}
	client := func(address, startTLS, seen string) Record {
		return NewClientRecord(&netreport.Client{Client: netreport.ClientAddress{IPAddress: address}, ListeningOn: ":25",
			Protocol: "tls", StartTLS: startTLS, Problems: []string{seen}}, laptop, "")
	}
	host := func(id, name string) Record {
		report := &machinereport.Report{}
		report.Machine.HostName = name
		return NewMachineRecord(report, Origin{Name: name, ID: id}, "")
	}
	failure := func(name, text string) Record { return NewErrorRecord(name, "443", errors.New(text), laptop, "") }
	records := []Record{
		at(client("192.0.2.9", "smtp", "new"), 5), at(client("192.0.2.9", "smtp", "old"), 1),
		at(client("192.0.2.9", "", "no STARTTLS"), 1), at(client("192.0.2.1", "", "first"), 1),
		at(host("3", "c"), 1), at(host("1", "new"), 5), at(host("1", "old"), 1), at(host("2", "b"), 1),
		at(NewServiceRecord(server("a.example", "443", "new"), laptop, ""), 5), at(NewServiceRecord(server("a.example", "443", "old"), laptop, ""), 1),
		at(failure("z.example", "new"), 5), at(failure("z.example", "old"), 1), at(failure("y.example", "x"), 1), at(failure("x.example", "x"), 1),
	}
	servers, clients, hosts, failed := Latest(records)
	got := []string{}
	for _, r := range slices.Concat(servers, clients, hosts) {
		switch r.Kind {
		case KindService:
			got = append(got, r.Service.ProtocolName)
		case KindClient:
			got = append(got, r.Client.Problems[0])
		case KindMachine:
			got = append(got, r.Machine.Machine.HostName)
		}
	}
	if want := []string{"new", "first", "new", "no STARTTLS", "new", "b", "c"}; !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
	if len(failed) != 3 || !strings.HasPrefix(failed[0], "x.example") || !strings.HasPrefix(failed[1], "y.example") || !strings.HasSuffix(failed[2], " UTC): new") {
		t.Errorf("failures %q", failed)
	}
}

// TestReadWarnings: a damaged file is read as far as it can be, with one
// warning for all the lines that were skipped, and a file that is not there is an error.
func TestReadWarnings(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "results.jsonl")
	good := `{"record":"error","format":1,"hordwise_version":"v0.1.0","target":{"host":"a.example","port":22},"error":"refused"}`
	lines := []string{
		good + " trailing", // more than one value
		`{"record":"service","format":1,"hordwise_version":"v0.1.0"}`, // no report
		`{"record":"client","format":1,"hordwise_version":"v0.1.0"}`,
		`{"record":"machine","format":1,"hordwise_version":"v0.1.0"}`,
		`{"record":"error","format":1,"hordwise_version":"v0.1.0"}`,
		`{"record":"error","format":1,"hordwise_version":"v0.1.0","target":{"host":["` + strings.Repeat("long", 60) + `"]}}`, // wrong type
		strings.TrimSuffix(good, "}") + `,"novel":1}`,                                                                        // a field that is not known
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	records, warnings, err := Read(path)
	if err != nil || len(records) != 1 || len(warnings) != 2 {
		t.Fatalf("%d records, error %v, warnings:\n%s", len(records), err, strings.Join(warnings, "\n"))
	}
	for i, want := range []string{
		path + " were skipped, as they are damaged or are not Hordwise results (the first are lines 1, 2, 3, 4 and 5)",
		path + ` was probably written by a newer version of Hordwise (v0.1.0), as it has something that this version does not know ("novel")`,
	} {
		if !strings.Contains(warnings[i], want) {
			t.Errorf("warning %d is %q, want %q", i, warnings[i], want)
		}
	}
	if _, _, err := Read(filepath.Join(folder, "missing")); err == nil {
		t.Error("a missing file was read")
	}
	if err := Append(folder, NewErrorRecord("a", "1", errors.New("x"), laptop, "")); err == nil {
		t.Error("a record was added to a folder")
	}
}

// TestFindSortsTheChoices: the names offered are in order, each once.
func TestFindSortsTheChoices(t *testing.T) {
	servers := []Record{}
	for _, name := range []string{"c.example", "a.example", "b.example", "a.example"} {
		servers = append(servers, NewServiceRecord(server(name, "443", ""), laptop, ""))
	}
	_, err := FindAll(servers, nil, nil, "missing")
	if err == nil || !strings.HasSuffix(err.Error(), " for a.example:443; b.example:443; c.example:443") {
		t.Errorf("error %v", err)
	}
}

// TestClientLabel: the port is the one listened on, left out if it is not known.
func TestClientLabel(t *testing.T) {
	for listening, want := range map[string]string{
		"127.0.0.1:18443": "client 192.0.2.9 at london (connected to laptop, port 18443)",
		"[::]:500":        "client 192.0.2.9 at london (connected to laptop, port 500)",
		"":                "client 192.0.2.9 at london (connected to laptop)",
	} {
		record := Record{Kind: KindClient, Site: "london", ScannedFrom: "laptop", Client: &netreport.Client{
			Client: netreport.ClientAddress{IPAddress: "192.0.2.9", Port: 50000}, ListeningOn: listening}}
		if got := ClientLabel(record); got != want {
			t.Errorf("listening on %q: got %q, want %q", listening, got, want)
		}
	}
}

// TestSkippedLines: the warning reads well for one line, a few and many, and a kind of
// record from a newer version has a warning of its own.
func TestSkippedLines(t *testing.T) {
	const good = `{"record":"error","format":1,"hordwise_version":"v0.1.0","target":{"host":"a.example","port":22},"error":"refused"}`
	path := filepath.Join(t.TempDir(), "x.jsonl")
	for text, want := range map[string]string{
		"hello\n" + good:  "line 1 of PATH was skipped, as it is damaged or is not a Hordwise result",
		"a\n\nb\n" + good: "2 lines of PATH were skipped, as they are damaged or are not Hordwise results (lines 1 and 3)",
		`{"record":"zebra","format":99,"hordwise_version":"v9.0.0"}`: "line 1 of PATH was skipped, as this version of Hordwise does not know that kind of result. " +
			"Use a newer version to read the whole file",
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, warnings, err := Read(path)
		if want = strings.ReplaceAll(want, "PATH", path); err != nil || len(warnings) != 1 || warnings[0] != want {
			t.Errorf("%q: %q, %v, want %q", text, warnings, err, want)
		}
	}
	if err := os.WriteFile(path, []byte("hello\nthere"), 0o600); err != nil {
		t.Fatal(err)
	}
	var none *NotResultsError
	if _, warnings, err := Read(path); !errors.As(err, &none) || len(warnings) != 0 {
		t.Errorf("another kind of file: %v, warnings %q", err, warnings)
	}
}
