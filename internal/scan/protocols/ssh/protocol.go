package ssh

// This file is what the rest of the scan uses this package by (see package protocol).

import (
	"bufio"
	"bytes"
	"io"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
)

// Scanning is how a server is found and scanned. It holds nothing.
type Scanning struct{}

var _ protocol.Scanning = Scanning{}

// How an SSH server is found. It speaks first, with a banner that starts "SSH-", so no port
// is guessed.

func (Scanning) Protocol() string      { return netreport.ProtocolSSH }
func (Scanning) Service(string) string { return "SSH" }
func (Scanning) UDPPorts() []string    { return nil }
func (Scanning) Ports() []string       { return nil }
func (Scanning) Greeting() string      { return "SSH-" }

// Scan fills in the report's SSH part.
func (Scanning) Scan(report *netreport.Service, target protocol.Target) {
	s := &Scanner{Address: target.Address, Via: target.Via, Timeout: target.Timeout}
	report.SSH = s.Scan()
}

// Listening reads the SSH clients that connect in listening mode. It holds nothing.
type Listening struct{}

var _ protocol.StreamListener = Listening{}

func (Listening) Name() string { return netreport.ProtocolSSH }

// StartedBy: an SSH client usually sends its banner at once (protocol.StreamListener).
func (Listening) StartedBy(first []byte) (detected string, yes bool) {
	return "SSH, recognised from the client's banner", bytes.HasPrefix(first, []byte("SSH-"))
}

// SilentPorts: none, as a silent client is taken to speak SSH on any port.
func (Listening) SilentPorts() []string { return nil }

// SilentReason: some SSH clients, such as PuTTY, wait for the server's
// banner first.
func (Listening) SilentReason() string {
	return "SSH, assumed because some SSH clients wait for a greeting, and the client sent nothing at first" + netreport.ToChooseProtocol
}

// ReadClient reads what the client offers (client.go).
func (Listening) ReadClient(report *netreport.Client, in *bufio.Reader, out io.Writer) {
	report.SSH = ScanClient(in, out)
	report.Introduced = report.SSH.ClientBanner
}
