package scanner

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/oraclereport"
	"github.com/hordwise/hordwise/internal/data/report/pptpreport"
	"github.com/hordwise/hordwise/internal/data/report/rdpreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/scan/protocols/starttls"
)

// TestConfirmGuess: a protocol taken from the port number is confirmed once the server
// has answered in it, and only then. What the user chose stays as it is.
func TestConfirmGuess(t *testing.T) {
	accepted := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}}}
	for name, c := range map[string]struct {
		protocol  string
		report    netreport.Service
		confirmed bool
	}{
		"PPTP answered":          {"pptp", netreport.Service{Protocol: "pptp", PPTP: &pptpreport.Report{ServerDetected: true}}, true},
		"PPTP did not":           {"pptp", netreport.Service{Protocol: "pptp", PPTP: &pptpreport.Report{}}, false},
		"SMB answered":           {"smb", netreport.Service{Protocol: "smb", SMB: &smbreport.Report{ServerDetected: true}}, true},
		"SMB did not":            {"smb", netreport.Service{Protocol: "smb", SMB: &smbreport.Report{}}, false},
		"Remote Desktop, no TLS": {starttls.RDP, netreport.Service{Protocol: ProtocolTLS, StartTLS: starttls.RDP, RDP: &rdpreport.Report{}}, true},
		"Oracle answered":        {"oracle", netreport.Service{Protocol: "oracle", Oracle: &oraclereport.Report{ListenerDetected: true}}, true},
		"Oracle did not":         {"oracle", netreport.Service{Protocol: "oracle", Oracle: &oraclereport.Report{}}, false},
		"IKEv2":                  {"ike", netreport.Service{Protocol: "ike", IKE: &ikereport.Report{IKEv2Supported: true}}, true},
		"only IKEv1":             {"ike", netreport.Service{Protocol: "ike", IKE: &ikereport.Report{IKEv1Detected: true}}, true},
		"no IKE":                 {"ike", netreport.Service{Protocol: "ike", IKE: &ikereport.Report{}}, false},
		"SQL Server":             {starttls.MSSQL, netreport.Service{Protocol: ProtocolTLS, StartTLS: starttls.MSSQL, TLS: accepted}, true},
		"SQL Server, strict":     {starttls.MSSQL, netreport.Service{Protocol: ProtocolTLS, StartTLS: starttls.MSSQL, MSSQLStrict: accepted}, true},
		"SQL Server, no answer":  {starttls.MSSQL, netreport.Service{Protocol: ProtocolTLS, StartTLS: starttls.MSSQL, TLS: &tlsreport.Report{}}, false},
	} {
		report := c.report
		report.ProtocolDetection = netreport.GuessedFromPort(c.protocol)
		confirmGuess(&report)
		if got := strings.HasSuffix(report.ProtocolDetection, "confirmed by the server's reply"); got != c.confirmed || !got && !netreport.IsGuess(report.ProtocolDetection) {
			t.Errorf("%s: %q", name, report.ProtocolDetection)
		}
		report.ProtocolDetection = netreport.ChosenProtocol(c.protocol)
		confirmGuess(&report)
		if report.ProtocolDetection != netreport.ChosenProtocol(c.protocol) {
			t.Errorf("%s, chosen: %q", name, report.ProtocolDetection)
		}
	}
}
