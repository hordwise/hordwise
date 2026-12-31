package output

// Tests of the readiness report with one of everything in it, in each format.

import (
	"encoding/csv"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/policyinfo"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/judge/estate"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/list"
)

func summaryOf(keyEstablishment, reason, certificate, overall string) judgement.Summary {
	return judgement.Summary{KeyEstablishment: judgement.Line{State: keyEstablishment, Reason: reason}, Authentication: judgement.Line{State: certificate}, Status: judgement.Line{State: overall}}
}

// fullEstate is readinessReport with clients, images, sites, a machine with
// nothing found on it and one with everything, and an answer of a check
// added later.
func fullEstate() *estate.Report {
	report := readinessReport()
	report.Answers = []subject.MachineAnswer{{Protocol: machinereport.AnswerVPN, Label: "VPN"}, {Protocol: machinereport.AnswerDisk, Label: "Data at rest"}, {Protocol: "later", Label: "Later check"}}
	report.Services[0].Site, report.Services[1].Site = "paris", "london"
	report.Services[1].NotLinked = "no machine has its address"
	report.Machines[0].Site = "paris"
	report.Machines[0].TPM = "TPM 2.0 (Intel)"
	report.Machines[0].Answers = machinereport.NewAnswers(machinereport.AnswerTLS, estate.No, machinereport.AnswerSSH, estate.Yes, machinereport.AnswerVPN, estate.Partly,
		machinereport.AnswerDisk, estate.Unknown, machinereport.AnswerCertificate, estate.No, "later", estate.Yes)
	report.Machines = append(report.Machines, estate.Item{Name: "bare", Answer: estate.None, Summary: summaryOf("None found", "", "None found", "None found")})
	report.Clients = []estate.Item{{Name: "client 192.0.2.7", Site: "london", ProtocolName: "TLS", Answer: estate.Yes, Checked: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		Summary: summaryOf("PQ only", "X25519MLKEM768", "Classical", "Ready"), RunsOn: "box", RunsOnAnswer: estate.Partly, RunsOnKeyEstablishment: "PQ in some software"}}
	report.Images = []estate.Item{{Name: "web:1", Machine: "box", Answer: estate.No, Summary: summaryOf("No PQ", "", "", ""), Reasons: []estate.Line{{Text: "TLS: OpenSSL 1.1.1"}, {Text: "SSH: old"}}}}
	return report
}

func TestReadinessTextOfEverything(t *testing.T) {
	text := written(t, func(out *strings.Builder) error { return WriteReadinessText(list.All(), out, fullEstate()) })
	wantInOrder(t, text,
		"\n\nMachines with no TLS, SSH or VPN software found: 1.\n",
		"KEY ESTABLISHMENT  NO PQ  ENCRYPTION OPTIONAL", "\nServices           1 ", "\nClients            0 ",
		"KEY ESTABLISHMENT  NO PQ  PQ IN SOME SOFTWARE", "  NONE FOUND  TOTAL\n-----------------  -----  -------------------  -------  ------------------  ----------  -----\nMachines           0      1                    0        0                   1           2\n"+
			"Images             1      0                    0        0                   0           1\n\nPQ READINESS",
		headed("SERVICES"), "not known: no machine has its address\n",
		headed("MACHINES"), "  box (Debian 13)\n  ---------------\n",
		"    Key establishment:  PQ in some software\n    Authentication:     Classical\n    PQ readiness:       Key establishment not ready\n    TLS:                not ready\n    SSH:                ready\n"+
			"    VPN:                partly ready\n    Data at rest:       unknown\n    Later check:        ready\n    TPM:                2.0 (Intel)\n    Serves:             old.example:443\n\n    Why:\n",
		"  bare\n  ----\n    Key establishment:  None found\n    Authentication:     None found\n    PQ readiness:       None found\n\n\n"+headed("CONTAINER IMAGES"),
		"web:1  box      No PQ              TLS: OpenSSL 1.1.1; SSH: old\n",
		headed("CLIENTS"), "\n  192.0.2.7  TLS       PQ only            Classical       Ready         X25519MLKEM768  box\n",
		headed("NOT SCANNED"))
	wantNone(t, text, "None were found.", notTrustedLabel)

	// Without images they are not counted, and a machine with software is not
	// one without.
	text = written(t, func(out *strings.Builder) error { return WriteReadinessText(list.All(), out, readinessReport()) })
	wantNone(t, text, "Images", "Machines with no TLS")
}

func TestReadinessTextOfNothing(t *testing.T) {
	text := written(t, func(out *strings.Builder) error { return WriteReadinessText(list.All(), out, &estate.Report{}) })
	wantInOrder(t, text, headed("SERVICES"), "  None were found.\n\n  No scans of services in the results file.\n",
		headed("MACHINES"), "  None were found.\n\n  Run `hordwise host`")
	doc := &document{}
	readinessTable(doc, [][]string{{"NAME"}}, "")
	if doc.String() != "  None were found.\n" {
		t.Errorf("a table with nothing to add says %q", doc.String())
	}
}

// What the policy file does not trust is a row in text, and a line of its own
// on the page.
func TestReadinessNotTrusted(t *testing.T) {
	report := readinessReport()
	report.Trust = judgement.NewTrust([]policyinfo.Untrusted{{Name: "lattice", Reason: "weakened in January"}})
	text := written(t, func(out *strings.Builder) error { return WriteReadinessText(list.All(), out, report) })
	wantInOrder(t, text, "Policy:", "Not trusted:   lattice (", "), by the policy file: weakened in January\n")
	page := written(t, func(out *strings.Builder) error { return WriteReadinessHTML(out, report) })
	wantInOrder(t, page, `<p class="meta">results.jsonl · made 2026-12-12 08:30:00 UTC</p>`, `<p class="policy"><strong>Policy:</strong> (none)</p>`, `<p class="not-trusted"><strong>Not trusted:</strong> lattice (`)
}

func readCSV(t *testing.T, report *estate.Report) []map[string]string {
	t.Helper()
	text := written(t, func(out *strings.Builder) error { return WriteReadinessCSV(out, report) })
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(text, "\uFEFF"))).ReadAll() // strict: every row as long as the first
	if err != nil {
		t.Fatal(err)
	}
	named := []map[string]string{}
	for _, row := range rows[1:] {
		cells := map[string]string{}
		for i, name := range rows[0] {
			if row[i] != "" {
				cells[name] = row[i]
			}
		}
		named = append(named, cells)
	}
	return named
}

func TestReadinessCSVOfEverything(t *testing.T) {
	rows := readCSV(t, fullEstate())
	kinds := []string{}
	for _, row := range rows {
		kinds = append(kinds, row["kind"])
	}
	if got := strings.Join(kinds, ","); got != "service,service,machine,machine,client,image,not scanned" {
		t.Fatalf("the rows are %s", got)
	}
	for i, want := range map[int]map[string]string{
		2: {"kind": "machine", "answer": "partly", "name": "box", "site": "paris", "operating_system": "Debian 13", "tls": "not ready", "ssh": "ready", "data_at_rest": "unknown",
			"reasons": "TLS: OpenSSL 1.1.1 too old", "serves": "old.example:443", "checked": "0001-01-01T00:00:00Z", "tpm": "TPM 2.0 (Intel)", "certificates": "not ready",
			"certificate_lines": "web.example (used by nginx, running): RSA 2048 (/etc/web.pem)", "vpn": "partly", "key_establishment": "PQ in some software", "authentication": "Classical",
			"pq_readiness": "Key establishment not ready", "later_check": "ready"},
		4: {"kind": "client", "answer": "ready", "name": "client 192.0.2.7", "site": "london", "protocol_name": "TLS", "runs_on": "box", "runs_on_answer": "partly",
			"checked": "2026-12-01T09:00:00Z", "key_establishment": "PQ only", "authentication": "Classical", "pq_readiness": "Ready"},
		6: {"kind": "not scanned", "answer": "unknown", "name": "gone.example port 443: refused"},
	} {
		for name, value := range want {
			if rows[i][name] != value {
				t.Errorf("row %d: %s is %q, want %q", i, name, rows[i][name], value)
			}
		}
		for name, value := range rows[i] {
			if want[name] != value {
				t.Errorf("row %d has %s %q, which is not wanted", i, name, value)
			}
		}
	}
	if err := WriteReadinessCSV(fullDisk{}, fullEstate()); err == nil {
		t.Error("a CSV that could not be written gave no error")
	}
}

// fullDisk is a file that nothing can be written to.
type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("the disk is full") }

func TestReadinessPageOfEverything(t *testing.T) {
	page := written(t, func(out *strings.Builder) error { return WriteReadinessHTML(out, fullEstate()) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page,
		`<b>Services: 2</b>`, `<div>Key establishment: <span class="no">1 No PQ</span>`, `<span class="yes">1 PQ only</span></div>`, `<span class="no">1 Key establishment not ready</span>`,
		`<b>Machines: 2</b>`, `<div>Key establishment: <span class="none">0 No PQ</span> <span class="partly">1 PQ in some software</span>`, `<span class="partly">1 Key establishment not ready</span>`,
		`<span class="none">1 None found</span>`, `1 with no TLS, SSH or VPN software found`,
		`<b>Container images: 1</b>`, `<div>Key establishment: <span class="no">1 No PQ</span> <span class="none">0 PQ in some software</span>`, `</div>`,
		`<b>Clients: 1</b>`, `<option value="">All sites</option><option>london</option><option>paris</option>`)
	// The answers are in the words of every readable report.
	wantInOrder(t, page, `<div>TLS: <span class="no">not ready</span>, SSH: <span class="yes">ready</span>, VPN: <span class="partly">partly ready</span>, data at rest: <span class="unknown">unknown</span>, later check: <span class="yes">ready</span></div><div>TPM 2.0 (Intel)</div>`)
	images := page[strings.Index(page, "<b>Container images"):strings.Index(page, "<b>Clients")]
	wantNone(t, images, "PQ readiness:", "None found") // which is counted only where there is one
	wantNone(t, page, "The reports (")

	// With no sites there is no menu of them.
	wantNone(t, written(t, func(out *strings.Builder) error { return WriteReadinessHTML(out, readinessReport()) }), "All sites", ">Site<")
}

func TestOwnAnswers(t *testing.T) {
	report := fullEstate()
	if got := ownAnswers(report.Answers, report.Machines[0]); len(got) != 3 || got[0] != (ownAnswer{"VPN", "partly ready", "partly"}) || got[1].Name != "data at rest" {
		t.Errorf("got %v", got)
	}
	windows := estate.Item{NotChecked: []string{machinereport.AnswerVPN}}
	if got := ownAnswers(report.Answers, windows); len(got) != 1 || got[0] != (ownAnswer{"VPN", "not checked", "unknown"}) || vpnCell(windows) != "not checked" {
		t.Errorf("a VPN that was not looked for: %v", got)
	}
	if got := ownAnswers(report.Answers, report.Machines[1]); len(got) != 0 {
		t.Errorf("a machine with no answers has %v", got)
	}
	for label, want := range map[string]string{"Data at rest": "data at rest", "VPN": "VPN", "X": "X", "": "", "A{": "A{"} {
		if got := midSentence(label); got != want {
			t.Errorf("midSentence(%q) = %q, want %q", label, got, want)
		}
	}
}

// TestClientName: the server name that a client asked for goes with its address.
func TestClientName(t *testing.T) {
	for _, test := range []struct{ name, asked, want string }{
		{"client ::1 (connected to dev, port 1)", "", "::1 (connected to dev, port 1)"},
		{"client ::1 at london (connected to dev)", "web.example", "::1 at london, asked for web.example (connected to dev)"},
		{"client ::1", "web.example", "::1, asked for web.example"},
	} {
		if got := clientName(estate.Item{Name: test.name, AskedFor: test.asked}); got != test.want {
			t.Errorf("got %q, want %q", got, test.want)
		}
	}
}

// TestReasonCell: the reason for the authentication is a sentence of its own.
func TestReasonCell(t *testing.T) {
	item := estate.Item{Summary: judgement.Summary{KeyEstablishment: judgement.Line{State: judgement.PQWithFallback, Reason: "ML-KEM-768"}, Status: judgement.Line{State: judgement.CertificateNotReady}}}
	if got := reasonCell(item); got != "ML-KEM-768. The policy does not accept classical certificates and SSH keys." {
		t.Errorf("got %q", got)
	}
	item.Summary.Status.State = judgement.Ready
	if got := reasonCell(item); got != "ML-KEM-768" {
		t.Errorf("nothing held back: got %q", got)
	}
}

func TestReportCount(t *testing.T) {
	if got := reportCount(map[string][]int{"S": {1, 3, 0}, "M": {2}}); got != 3 {
		t.Errorf("got %d, want 3", got)
	}
}

// A developer's machine can have dozens of Go programs that are not ready.
func TestCrowdedReasons(t *testing.T) {
	program := func(name string) estate.Line { return estate.Line{Text: "Go program " + name} }
	reasons := []estate.Line{{Text: "first"}, program("a"), program("b"), {Text: "between"}, program("c"), program("d")}
	if got := shortenedReasons(list.All(), reasons); onOneLine(got) != onOneLine(reasons) {
		t.Errorf("one more than the limit: got %q", got)
	}
	got := shortenedReasons(list.All(), append(reasons, program("e"), estate.Line{Text: "last"}))
	want := []estate.Line{{Text: "first"}, program("a"), program("b"), {Text: "between"}, program("c"), {Text: "2 more Go programs are not shown. " + listAll}, {Text: "last"}}
	if onOneLine(got) != onOneLine(want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// TestRunsOn: a service names the machine it is on by the number of its row, and
// links to it, as two machines can have one name.
func TestRunsOn(t *testing.T) {
	host := func(id, address, answer string) results.Record {
		return results.Record{Kind: results.KindMachine, MachineID: id, Machine: &machinereport.Report{Machine: machinereport.Machine{HostName: "box", Addresses: []string{address}},
			PQReadiness: &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, answer, machinereport.AnswerSSH, answer)}}}
	}
	service := results.Record{Kind: results.KindService, Service: &netreport.Service{Protocol: netreport.ProtocolTLS, ProtocolName: "HTTPS",
		Target: netreport.Target{Host: "web.example", Port: 443, IPAddress: "192.0.2.4"}, TLS: &tlsreport.Report{}}}
	report := estate.Build(list.All(), []results.Record{service}, nil,
		[]results.Record{host("ready", "192.0.2.4", machinereport.ReadyYes), host("not-ready", "192.0.2.3", machinereport.ReadyNo)}, nil, "r")
	page := written(t, func(out *strings.Builder) error { return WriteReadinessHTML(out, report) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page, "By default, the services that most need attention are listed first.", `<a href="#row-M2">box (M2)</a>`,
		"By default, the machines that most need attention are listed first.", `<tr id="row-M1"`, `<tr id="row-M2"`,
		"1 service", `<td class="ref">S1</td><td>web.example`, ", HTTPS</td>")
	wantNone(t, page, "0 services")
}
