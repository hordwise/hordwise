package services

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/subject"
)

// What cannot be told of a service's cause is said to be unknown.
func TestCauseUnknown(t *testing.T) {
	part := func(answer, why string) machinereport.PQPart {
		return machinereport.PQPart{Protocol: machinereport.AnswerTLS, What: "OpenSSL", Path: "/x", PostQuantum: answer, Why: why}
	}
	service := servicereport.Service{Port: 443, Programs: []string{"web"}}
	report := &machinereport.Report{Machine: machinereport.Machine{OS: "linux"}, ReadinessFacts: &machinereport.ReadinessFacts{Files: []machinereport.FileUse{{Path: "/x", Programs: []string{"web"}}}}}
	if got := cause(report, service, []machinereport.PQPart{part(machinereport.ReadyUnknown, "")}, ruling{}); got != "The cause is unknown. It has loaded OpenSSL, which may not offer ML-KEM as it is used here" {
		t.Errorf("one library: %q", got)
	}
	// A library of another protocol, or one with no file, is not the one it uses.
	ssh, nowhere := part(machinereport.ReadyNo, ""), part(machinereport.ReadyNo, "")
	ssh.Protocol, nowhere.Path = "SSH", ""
	if got := cause(report, service, []machinereport.PQPart{ssh, nowhere}, ruling{}); !strings.Contains(got, "was not identified") {
		t.Errorf("other parts: %q", got)
	}
	// SChannel is Windows' own.
	schannel := machinereport.PQPart{Protocol: machinereport.AnswerTLS, Name: "SChannel", What: "SChannel", PostQuantum: machinereport.ReadyNo}
	if got := librariesOf(report, service, []machinereport.PQPart{schannel}); len(got) != 0 {
		t.Errorf("on Linux: %+v", got)
	}
	// A Java server with no reason given is worded like any other.
	java := service
	java.Application = "Jetty"
	if got := cause(report, java, []machinereport.PQPart{part(machinereport.ReadyNo, "")}, ruling{}); !strings.Contains(got, "The cause is the library (OpenSSL cannot") {
		t.Errorf("Java with no reason: %q", got)
	}
}

// page takes down what a subject draws, a line for each thing.
type page struct {
	subject.Drawing // nil: anything not below is not expected
	lines           []string
}

func (p *page) add(line string)               { p.lines = append(p.lines, line) }
func (p *page) Heading(text string)           { p.add(text) }
func (p *page) Explain(text string)           { p.add(text) }
func (p *page) Note(text string)              { p.add(text) }
func (p *page) Subheading(text string)        { p.add(text) }
func (p *page) VerdictColumn() string         { return "COMPLIANCE" }
func (p *page) NotAssessed(why string) string { return "not assessed " + why }
func (p *page) NamedTable(_ int, columns []string, rows [][]string) {
	p.HeadedTable(0, append([][]string{columns}, rows...))
}
func (p *page) AnswerText(answer string) string { return "answer " + answer }
func (p *page) LongList(label string, items []string) string {
	return label + ": " + strings.Join(items, ", ")
}
func (p *page) Finding(_, about string, problems []string) {
	p.add(about + " > " + strings.Join(problems, " > "))
}
func (p *page) List(heading string, l []string) { p.add(heading + " " + strings.Join(l, "; ")) }
func (p *page) HeadedTable(_ int, rows [][]string) {
	for _, row := range rows {
		p.add(strings.Join(row, " | "))
	}
}

func TestDraw(t *testing.T) {
	draw := func(report *machinereport.Report, v *judgement.Report) string {
		p := &page{}
		Subject{}.Draw(report, v, nil, p)
		return strings.Join(p.lines, "\n")
	}
	if got := draw(&machinereport.Report{}, &judgement.Report{}); got != "" {
		t.Errorf("no check made: %q", got)
	}

	const asRoot = "Some programs have no name here"
	unknown := servicereport.Service{Port: 9999, Programs: []string{processreport.UnknownProgram}, NotChecked: "reason one"}
	report := &machinereport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{unknown}}}
	got := draw(report, &judgement.Report{NonCompliant: judgement.PlainFindings("something else: x")})
	if !strings.Contains(got, "(no service answered with TLS)") || !strings.Contains(got, asRoot) || strings.Contains(got, "Non-compliant findings") {
		t.Errorf("nothing answered: %q", got)
	}

	report.Machine.Administrator = scalar.Yes
	web := servicereport.Service{Port: 443, Programs: []string{"nginx"}, ProtocolName: "HTTPS", TLS: accepting("x25519", "X25519")}
	report.ServiceCheck.Services = append(report.ServiceCheck.Services, web)
	about := titleStart + "nginx on port 443: "
	got = draw(report, &judgement.Report{NonCompliant: judgement.Findings{{Item: title(entry{service: web}), Problems: []string{"one", "more"}}, {Text: "other: x"}}, NotJudged: []string{about + "two"}, NotCovered: []string{about + "three"}})
	for _, want := range []string{"HTTPS | TLS 1.3 | 1 classical: x25519 | answer " + machinereport.ReadyNo, "There is no result for port 9999", "nginx on port 443 > one > more\n",
		"Could not be judged nginx on port 443: two\n", "Not covered by the policy nginx on port 443: three"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in %q", want, got)
		}
	}
	if strings.Contains(got, asRoot) {
		t.Error("an administrator is told to run it as root")
	}
}
