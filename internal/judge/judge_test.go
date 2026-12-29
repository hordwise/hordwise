package judge

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/netreport"
	"github.com/dernspur/dernspur/internal/data/report/tlsreport"
	"github.com/dernspur/dernspur/internal/judge/policy"
	"github.com/dernspur/dernspur/internal/subject/list"
)

// TestScansInsideAreJudged: the scans that a server's report holds inside it,
// of where it redirects to and of its HTTP/3 service, are judged as well, and
// so are those inside them.
func TestScansInsideAreJudged(t *testing.T) {
	server := func(redirect, quic *netreport.Service) *netreport.Service {
		return &netreport.Service{TLS: &tlsreport.Report{}, RedirectScan: redirect, QUICScan: quic}
	}
	quic := server(nil, nil)
	report := server(server(nil, server(nil, nil)), quic)
	Server(policy.Default(list.All()), report)
	for name, each := range map[string]*netreport.Service{"the server": report, "its HTTP/3": quic,
		"the redirect": report.RedirectScan, "the redirect's HTTP/3": report.RedirectScan.QUICScan} {
		if each.Verdicts == nil || each.Verdicts.Policy == nil {
			t.Errorf("%s was not judged", name)
		}
	}
}
