package services

import (
	"slices"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/servicereport"
	"github.com/dernspur/dernspur/internal/subject"
)

// noted takes down the problems notes about a service.
type noted struct {
	subject.HostFindings // nil: anything not below is not expected
	lines                []string
}

func (n *noted) NoteAbout(item, problem string, v judgement.Verdict) {
	n.lines = append(n.lines, item+": "+problem+" ("+v.Reason()+")")
}

// Everything that fails for one reason is one finding, and something with two reasons is
// under both.
func TestServiceFindings(t *testing.T) {
	bad := func(reasons ...judgement.Reason) judgement.Verdict {
		return judgement.Verdict{Classification: judgement.NonCompliant, Reasons: reasons}
	}
	quantum := func(what string) judgement.Reason {
		return judgement.Reason{Primitives: []string{what}, Text: "quantum-vulnerable"}
	}
	sha1 := judgement.Reason{Primitives: []string{"HMAC-SHA-1"}, Text: "old"}
	host := &noted{}
	f := &serviceFindings{service: "s", host: host}
	f.Note("Protocol version", "TLS 1.0", bad(sha1))
	f.Note("Protocol version", "TLS 1.1", bad(sha1))
	f.Note("TLS 1.2 cipher suite", "A", bad(quantum("ECDHE"), sha1))
	f.Note("TLS 1.2 cipher suite", "B", bad(quantum("DHE")))
	f.Note("TLS 1.2 cipher suite", "C", judgement.Verdict{Classification: judgement.Compliant})
	f.Note("TLS 1.3 key establishment group", "odd", judgement.Verdict{Classification: judgement.NotPreferred, Reasons: []judgement.Reason{sha1}})
	f.Note("TLS 1.3 key establishment group", "x25519", bad(quantum("X25519")))
	f.Note("TLS 1.2 key exchange curve", "x25519", bad(quantum("X25519")))
	f.Note("TLS 1.3 signature scheme", "D", bad(judgement.Reason{Primitives: []string{"SHA-224"}, Text: "weak"}))
	f.Note("TLS 1.3 signature scheme", "E", bad())
	f.write()
	want := []string{
		"s: TLS 1.0, TLS 1.1 and TLS 1.2 cipher suite A (HMAC-SHA-1: old)",
		"s: 2 TLS 1.2 cipher suites, such as A, and key establishment method x25519 (quantum-vulnerable)",
		"s: signature scheme D (SHA-224: weak)",
		"s: signature scheme E ()",
	}
	if !slices.Equal(host.lines, want) {
		t.Errorf("got\n%q\nwant\n%q", host.lines, want)
	}
}

// Services with the same findings are named together, each program once.
func TestTogether(t *testing.T) {
	on := func(program, container string, port int) entry {
		return entry{service: servicereport.Service{Port: port, Programs: []string{program}, Container: container}}
	}
	for want, services := range map[string][]entry{
		"nginx on port 443":                 {on("nginx", "", 443)},
		"dovecot on ports 110, 143 and 993": {on("dovecot", "", 110), on("dovecot", "", 143), on("dovecot", "", 993)},
		"slapd on ports 389 and 636; httpd on port 443; httpd on port 443 in web": {
			on("slapd", "", 389), on("httpd", "", 443), on("slapd", "", 636), on("httpd", "web", 443)},
	} {
		if got := together(services); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// Only a port that Dernspur chose to leave alone is said not to be checked.
func TestNoResult(t *testing.T) {
	for want, c := range map[string]struct {
		reason string
		ports  []string
	}{
		"Port 80 (httpd) was not checked, as it is the standard port for HTTP without encryption.": {servicereport.PlainHTTP, []string{"80 (httpd)"}},
		"These ports were not checked, as neither the port nor its program is known to use TLS: 1 (a), 2 (b).": {
			servicereport.NotRecognised, []string{"1 (a)", "2 (b)"}},
		"Port 3306 was not checked, as it may lead to MySQL or MariaDB in a container or on another machine. Both can block this machine's address after unfinished connections.": {
			servicereport.MayBeBanned, []string{"3306"}},
		"These ports were not checked, as each may lead to MySQL or MariaDB in a container or on another machine: 3306, 3306 in web. Both can block this machine's address after unfinished connections.": {
			servicereport.MayBeBanned, []string{"3306", "3306 in web"}},
		"Port 8 (a) was checked, but accepted no TLS connection.": {servicereport.NoneAccepted, []string{"8 (a)"}},
		"Ports 8 (a) and 9 (b) were checked, but accepted no TLS connection (server replied 454).": {
			servicereport.NoneAccepted + ": server replied 454", []string{"8 (a)", "9 (b)"}},
		"There is no result for port 8 (a): timed out.":            {"timed out", []string{"8 (a)"}},
		"There is no result for ports 8 (a) and 9 (b): timed out.": {"timed out", []string{"8 (a)", "9 (b)"}},
	} {
		if got := noResult(c.reason, c.ports); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
