package ike

// This file is what the rest of the scan uses this package by (see package protocol).

import (
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
)

// Scanning is how a server is found and scanned. It holds nothing.
type Scanning struct{}

var _ protocol.Scanning = Scanning{}

// How an IKE server is found. It runs over UDP, which cannot be told apart by connecting,
// so a scan of port 500 or 4500 is taken to be IKE. Port 4500 is NAT traversal.

func (Scanning) Protocol() string { return netreport.ProtocolIKE }
func (Scanning) Service(port string) string {
	if port == "4500" {
		return "IKE / IPsec VPN with NAT traversal (UDP)"
	}
	return "IKE / IPsec VPN (UDP)"
}
func (Scanning) UDPPorts() []string { return []string{"500", "4500"} }
func (Scanning) Ports() []string    { return nil }
func (Scanning) Greeting() string   { return "" }

// Scan fills in the report's IKE part.
func (Scanning) Scan(report *netreport.Service, target protocol.Target) {
	s := &Scanner{Address: target.Address, Via: target.Via, Timeout: target.Timeout, NATTraversal: strings.HasSuffix(target.Address, ":4500")}
	report.IKE = s.Scan()
}

// Listening reads the IKE clients that connect in listening mode. It holds nothing.
type Listening struct{}

var _ protocol.DatagramListener = Listening{}

func (Listening) Name() string { return netreport.ProtocolIKE }

// ClientsName, UDPPorts and PortReason say when listening mode expects IKE
// clients (protocol.DatagramListener): it uses UDP, on ports 500 and 4500.
func (Listening) ClientsName() string { return "IKE (VPN)" }
func (Listening) UDPPorts() []string  { return []string{"500", "4500"} }
func (Listening) PortReason() string {
	return netreport.GuessedFromPort(netreport.ProtocolIKE)
}

// Conversation is the number the client chose for the attempt, which it
// repeats when it sends its message again.
func (Listening) Conversation(datagram []byte) string { return InitiatorSPI(datagram) }

// ReadDatagram reads the client's first message (client.go).
func (Listening) ReadDatagram(report *netreport.Client, datagram []byte) (reply []byte) {
	report.IKE, reply = ScanClient(datagram)
	return reply
}
