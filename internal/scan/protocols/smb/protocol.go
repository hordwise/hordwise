package smb

// This file is what the rest of the scan uses this package by (see package protocol).

import (
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
)

// Scanning is how a server is found and scanned. It holds nothing.
type Scanning struct{}

var _ protocol.Scanning = Scanning{}

// How a file server is found: by its port, as it says nothing first.

func (Scanning) Protocol() string      { return "smb" }
func (Scanning) Service(string) string { return "File sharing (SMB)" }
func (Scanning) UDPPorts() []string    { return nil }
func (Scanning) Ports() []string       { return []string{"445"} }
func (Scanning) Greeting() string      { return "" }

// Scan fills in the report's SMB part.
func (Scanning) Scan(report *netreport.Service, target protocol.Target) {
	s := &Scanner{Address: target.Address, Via: target.Via, Timeout: target.Timeout}
	report.SMB = s.Scan()
}
