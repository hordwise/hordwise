package oracle

// This file is what the rest of the scan uses this package by (see package protocol).

import (
	"github.com/dernspur/dernspur/internal/data/report/netreport"
	"github.com/dernspur/dernspur/internal/scan/protocol"
)

// Scanning is how a server is found and scanned. It holds nothing.
type Scanning struct{}

var _ protocol.Scanning = Scanning{}

// How an Oracle Net listener is found. It says nothing first, so it is known by its usual
// port. Oracle's TLS listener (TCPS) uses other ports, such as 2484, and the TLS scanner
// handles it.

func (Scanning) Protocol() string      { return "oracle" }
func (Scanning) Service(string) string { return "Oracle Database (Oracle Net, no TLS)" }
func (Scanning) UDPPorts() []string    { return nil }
func (Scanning) Ports() []string       { return []string{"1521"} }
func (Scanning) Greeting() string      { return "" }

// Scan fills in the report's Oracle part.
func (Scanning) Scan(report *netreport.Service, target protocol.Target) {
	s := &Scanner{Address: target.Address, Via: target.Via, Timeout: target.Timeout}
	report.Oracle = s.Scan()
}
