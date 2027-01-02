package main

import (
	"bytes"
	"html"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/judge"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/judge/readiness"
	"github.com/hordwise/hordwise/internal/render/output"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// TestServiceVerdictsLinkToTheirFinding: on a web page each non-compliant service of the software
// tables links to the line that names it and says why, also if it is ready. Services with the same
// findings share a line, and ports in a row are written as one.
func TestServiceVerdictsLinkToTheirFinding(t *testing.T) {
	report := linuxServices()
	report.Machine.Administrator = scalar.Yes
	weak := answeredWith([]string{"TLS 1.0", "TLS 1.3"}, "X25519MLKEM768") // ready, and not compliant
	for port := 61000; port <= 61003; port++ {
		report.ServiceCheck.Services = append(report.ServiceCheck.Services,
			servicereport.Service{Port: port, Address: "127.0.0.1", Programs: []string{"qemu"}, ProtocolName: "SPICE (TLS)", TLS: weak})
	}
	report.PQReadiness = readiness.Assess(list.All(), report)
	judge.Host(list.All(), policy.BuiltIn(policy.Standard, list.All()), report)
	var written bytes.Buffer
	if err := output.WriteHostHTML(list.All(), &written, report); err != nil {
		t.Fatal(err)
	}
	page := written.String()
	if file := os.Getenv("HORDWISE_TEST_PAGE"); file != "" { // to look at it in a browser
		if err := os.WriteFile(file, written.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tags := regexp.MustCompile(`<[^>]*>`)
	plain := func(part string) string { return html.UnescapeString(tags.ReplaceAllString(part, "")) }
	findings := map[string]string{} // the line, by its id and reference
	for _, row := range regexp.MustCompile(`(?s)<tr id="(finding-\d+)"><td class="ref mark-bad">([\d.]+)</td><td>(.*?)</td></tr>`).FindAllStringSubmatch(page, -1) {
		findings[row[1]+" "+row[2]] = plain(row[3])
	}
	_, table, _ := strings.Cut(page, "Services (")
	table, _, _ = strings.Cut(table, "</table>")
	link := regexp.MustCompile(`\(see <a href="#(finding-\d+)">([\d.]+)</a>\)`)
	ready, seen := 0, 0
	for _, row := range strings.Split(table, "<tr>")[1:] {
		if !strings.Contains(row, ">non-compliant<") {
			continue
		}
		seen++
		cells := strings.Split(row, "</td>")
		name := plain(cells[1])
		to := link.FindStringSubmatch(row)
		if to == nil {
			t.Errorf("%s has no link", name)
			continue
		}
		program, _, _ := strings.Cut(name, " on port ")
		if line := findings[to[1]+" "+to[2]]; !strings.Contains(line, program+" on port") {
			t.Errorf("%s links to %q", name, line)
		}
		if plain(cells[3]) == "ready" {
			ready++
		}
	}
	if ready != 4 || seen < 10 {
		t.Errorf("%d non-compliant services, %d of them ready", seen, ready)
	}
	if !strings.Contains(page, "qemu on ports 61000 to 61003<ul>") {
		t.Error("the ports in a row are not written as one")
	}
}
