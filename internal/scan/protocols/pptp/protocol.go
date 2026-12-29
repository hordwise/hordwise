package pptp

// This file is what the rest of the scan uses this package by (see package protocol).

import (
	"github.com/dernspur/dernspur/internal/data/report/netreport"
	"github.com/dernspur/dernspur/internal/scan/protocol"
)

// Scanning is how a server is found and scanned. It holds nothing.
type Scanning struct{}

var _ protocol.Scanning = Scanning{}

// How a PPTP server is found: by its port, as it says nothing first.

func (Scanning) Protocol() string      { return "pptp" }
func (Scanning) Service(string) string { return "PPTP VPN" }
func (Scanning) UDPPorts() []string    { return nil }
func (Scanning) Ports() []string       { return []string{"1723"} }
func (Scanning) Greeting() string      { return "" }

// Scan fills in the report's PPTP part.
func (Scanning) Scan(report *netreport.Service, target protocol.Target) {
	s := &Scanner{Address: target.Address, Via: target.Via, Timeout: target.Timeout}
	report.PPTP = s.Scan()
}
