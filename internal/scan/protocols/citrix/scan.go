// Package citrix recognises a Citrix desktop, which speaks first: it sends the name of its protocol, ICA.
// A scan reads that and hangs up. Port 1494 is the usual one.
//
// The greeting comes from nmap's list of services (nmap-service-probes). This has not been tried on a real
// Citrix desktop, as the software was not to be had.
package citrix

import (
	"errors"
	"io"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/citrixreport"
	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
	"github.com/hordwise/hordwise/internal/util/connect"
)

// Name is the protocol's name, as used with --protocol.
const Name = "citrix"

// greeting is how the server starts. It is known to send it twice; once is enough to know it by.
const greeting = "\x7f\x7fICA\x00"

var errNotCitrix = errors.New("the server did not answer like a Citrix desktop")

// Scanning is how a Citrix desktop is found and scanned. It holds nothing.
type Scanning struct{}

var _ protocol.Scanning = Scanning{}

func (Scanning) Protocol() string      { return Name }
func (Scanning) Service(string) string { return "Citrix desktop (ICA)" }
func (Scanning) UDPPorts() []string    { return nil }

// Ports are none, as the server speaks first. A silent one on port 1494 is not taken to be Citrix.
func (Scanning) Ports() []string { return nil }

func (Scanning) Greeting() string { return greeting }

// Scan fills in the Citrix part of the report.
func (Scanning) Scan(report *netreport.Service, target protocol.Target) {
	report.Citrix = &citrixreport.Report{Notes: []string{}, Problems: []string{}}
	if err := readGreeting(target); err != nil {
		report.Citrix.Incomplete = coverage.Add(nil, coverage.NotTested)
		report.Citrix.Problems = append(report.Citrix.Problems, connect.Explain(err))
		return
	}
	report.Citrix.ServerDetected = true
}

// readGreeting gives an error if the server does not greet as Citrix does.
func readGreeting(target protocol.Target) error {
	timeout := target.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	conn, err := connect.Dial(target.Via, "tcp", target.Address, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	got := make([]byte, len(greeting))
	n, err := io.ReadFull(conn, got)
	if n > 0 && string(got[:n]) != greeting[:n] {
		return errNotCitrix // whatever else went wrong
	}
	return err
}
