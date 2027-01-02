// Package protocol is what the scan asks of each protocol: how to scan a server
// (Scanning, or Carrier for one that carries TLS inside it) and how to read a client in
// listening mode (StreamListener and DatagramListener).
//
// Each protocol is a package under scan/protocols. Package scanner has the table of what
// scans servers (scans.go), and package listener that of what reads clients. Judging and
// drawing what was found is the business of the subjects (package subject), which know
// nothing of this: a program that only judges saved results needs no scanner.
package protocol

import (
	"time"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/util/connect"
)

// Scanning is a protocol that has a part of the report of its own (SSH): how a server of it
// is found, and how it is scanned. (One whose result is a TLS report is a Carrier.)
type Scanning interface {
	// Protocol is the name given with --protocol and kept in the report's
	// Protocol field ("pptp"), and the name the policy file uses for it.
	Protocol() string

	// Service is the readable name of what was scanned ("PPTP VPN"); port
	// is the port scanned, for a protocol that is named differently on
	// another (IKE's NAT traversal).
	Service(port string) string

	// UDPPorts are the ports where the protocol runs over UDP. UDP cannot
	// be told apart by connecting, so a scan of one of these ports goes by
	// the number alone; nil for a protocol that uses TCP.
	UDPPorts() []string

	// Ports are the ports the protocol usually uses, on which a silent
	// server is taken to speak it; nil for none.
	Ports() []string

	// Greeting is how the server's first message starts ("SSH-"), if the
	// server speaks first and that tells it from the others; "" for none.
	Greeting() string

	// Scan scans the server and puts the result in its part of the report.
	Scan(report *netreport.Service, target Target)
}

// Recognising is implemented by a Scanning whose servers speak first, with a message that does not
// always start with the same bytes (RustDesk's starts with its length).
type Recognising interface {
	// Recognises says whether a server's first message, or the start of it, is this protocol's.
	Recognises(greeting []byte) bool
}

// Target says what a protocol is to scan: where the server is, and the names the user
// gave for it.
type Target struct {
	// Address is the "ip:port" to send to, and Port the port alone.
	Address string
	Port    string
	// Host is the host name or IP address the user asked for, and
	// ServerName the name to send in the handshake (empty to let the
	// scanner choose).
	Host       string
	ServerName string
	// Timeout is how long to wait for each step.
	Timeout time.Duration
	// Via is how the connections are to be opened (package connect): nil
	// for the ordinary way, from this machine's own network.
	Via connect.Way
	// Chosen is true when the user named the protocol (--protocol), false
	// when it was tried because of the port number.
	Chosen bool
	// Key is a secret the user gave for this protocol, whose type only
	// the carrier knows (OpenVPN's shared key); nil if none.
	Key any
}
