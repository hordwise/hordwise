// Package rustdesk scans RustDesk, which shows and controls the screen of a computer.
//
// A computer that accepts direct IP access speaks first, with what is needed to hash the password.
// Nothing is encrypted, then or later. A RustDesk server waits, and answers a question about the
// connection that any RustDesk program may ask. A scan goes no further than either.
//
// The encryption of a session through a server is agreed between the two computers, and asking for one
// needs the computer's ID. It is reported by a scan of the machine itself (collectors/rustdesk).
package rustdesk

import (
	"bytes"
	"errors"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
	"github.com/hordwise/hordwise/internal/util/connect"
)

// Name is the protocol's name, as used with --protocol.
const Name = "rustdesk"

// Scanning is how RustDesk is found and scanned. It holds nothing.
type Scanning struct{}

var (
	_ protocol.Scanning    = Scanning{}
	_ protocol.Recognising = Scanning{}
)

func (Scanning) Protocol() string      { return Name }
func (Scanning) Service(string) string { return "RustDesk" }
func (Scanning) UDPPorts() []string    { return nil }

// Ports are those of a server, which waits for the client. A computer speaks first, on any port.
func (Scanning) Ports() []string {
	return []string{strconv.Itoa(rustdeskreport.PortNATTest), strconv.Itoa(rustdeskreport.PortMain)}
}

// Greeting is none: the first byte of a computer's message is its length, which varies.
func (Scanning) Greeting() string { return "" }

// Recognises says whether a greeting is a computer's.
func (Scanning) Recognises(greeting []byte) bool {
	message, err := readMessage(bytes.NewReader(greeting))
	return err == nil && isHash(message)
}

// Scan fills in the RustDesk part of the report.
func (Scanning) Scan(report *netreport.Service, target protocol.Target) {
	report.RustDesk = (&Scanner{Address: target.Address, Timeout: target.Timeout, Via: target.Via}).Scan()
	switch report.RustDesk.Kind {
	case rustdeskreport.KindComputer:
		report.ProtocolName = "RustDesk direct IP access"
	case rustdeskreport.KindServer:
		report.ProtocolName = "RustDesk server"
	}
}

// Scanner holds the settings for scanning one service.
type Scanner struct {
	// Address is the "ip:port" to connect to.
	Address string

	// Timeout is how long to wait for the connection and for an answer.
	Timeout time.Duration

	// Via is how the connection is opened (package connect): nil for the
	// ordinary way, from this machine's own network.
	Via connect.Way
}

// longestGreetingWait is how long to wait for a computer, which speaks at once.
const longestGreetingWait = 2 * time.Second

// Scan finds out which of the two it is.
func (s *Scanner) Scan() *rustdeskreport.Report {
	report := &rustdeskreport.Report{Notes: []string{}, Problems: []string{}}
	kind, err := s.ask()
	if err != nil {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NotTested)
		report.Problems = append(report.Problems, connect.Explain(err))
		return report
	}
	report.ServerDetected, report.Kind = true, kind
	return report
}

// ask listens, and then asks what a server answers.
func (s *Scanner) ask() (kind string, err error) {
	timeout := s.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	conn, err := connect.Dial(s.Via, "tcp", s.Address, timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	message, err := readWithin(conn, min(timeout, longestGreetingWait))
	if err == nil {
		if isHash(message) {
			return rustdeskreport.KindComputer, nil
		}
		return "", errNotRustDesk
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		return "", err
	}
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	if _, err := conn.Write(natTest); err != nil {
		return "", err
	}
	if message, err = readWithin(conn, timeout); err != nil {
		return "", err
	}
	if !isNATAnswer(message) {
		return "", errNotRustDesk
	}
	return rustdeskreport.KindServer, nil
}

func readWithin(conn net.Conn, wait time.Duration) ([]byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return nil, err
	}
	return readMessage(conn)
}
