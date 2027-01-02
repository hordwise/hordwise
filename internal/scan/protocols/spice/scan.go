// Package spice scans a SPICE server, which shows the screen of a virtual machine (QEMU's, and with it
// Proxmox's and libvirt's).
//
// The client speaks first, and asks for a channel: the screen, the keyboard and so on. The server says
// whether it may use this port, which ways to log in there are, and the key that a password is to be
// encrypted with. All that comes before the login, and a scan goes no further.
//
// Nothing in the protocol changes to TLS. TLS starts at the first byte, on a port of its own, and the
// same messages follow inside it. Such a port is scanned as any TLS service (package tlsscan), and
// asked inside TLS only whether it is SPICE.
package spice

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/spicereport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
	"github.com/hordwise/hordwise/internal/scan/protocols/tlsscan"
	"github.com/hordwise/hordwise/internal/util/connect"
)

// Name is the protocol's name, as used with --protocol.
const Name = "spice"

// channel is a kind of connection, with its number in the messages.
type channel struct {
	number byte
	name   string
}

// mainChannel is the one that every server has.
const mainChannel = 1

// channels are those to ask for. Number 7 is no longer used.
var channels = []channel{
	{mainChannel, "Main"},
	{2, "Screen"},
	{3, "Keyboard and mouse"},
	{4, "Mouse pointer"},
	{5, "Sound"},
	{6, "Microphone"},
	{8, "Smart card"},
	{9, "USB devices"},
	{10, "Serial port"},
	{11, "Shared folder"},
}

// Scanning is how a SPICE server is found and scanned. It holds nothing.
type Scanning struct{}

var _ protocol.Scanning = Scanning{}

func (Scanning) Protocol() string      { return Name }
func (Scanning) Service(string) string { return "SPICE" }
func (Scanning) UDPPorts() []string    { return nil }

// Ports are none: SPICE has no port of its own. Those that it shares with VNC are taken for VNC's
// first (see scanner/spice.go).
func (Scanning) Ports() []string { return nil }

// Greeting is how the server answers anything that is not SPICE, such as the TLS that a scan tries
// first. It does not speak before the client does.
func (Scanning) Greeting() string { return magic }

// Scan fills in the SPICE part of the report, or for a TLS port the TLS part. The report is then a
// TLS service's, as OpenVPN's is.
func (Scanning) Scan(report *netreport.Service, target protocol.Target) {
	s := &Scanner{Address: target.Address, Timeout: target.Timeout, Via: target.Via}
	found, usesTLS := s.Scan()
	if !usesTLS {
		report.SPICE = found
		return
	}
	throughTLS := (&tlsscan.Scanner{Address: target.Address, Host: target.Host, ServerName: target.ServerName, Timeout: target.Timeout, Via: target.Via}).Scan()
	if !throughTLS.AnsweredWithAlert && !slices.ContainsFunc(throughTLS.ProtocolVersions, func(v tlsreport.VersionReport) bool { return v.Supported }) {
		report.SPICE = found // it has no TLS either
		return
	}
	report.Protocol, report.TLS = netreport.ProtocolTLS, throughTLS
	if !NameTLS(report, target) {
		report.ProtocolName = "TLS"
		report.TLS.Notes = append(report.TLS.Notes, "The server did not answer in SPICE inside TLS, and may be another kind of service.")
	}
}

// NameTLS asks a TLS service whether it is SPICE, and if it is, says so in the report.
func NameTLS(report *netreport.Service, target protocol.Target) bool {
	s := &Scanner{Address: target.Address, Timeout: target.Timeout, Via: target.Via}
	got, err := s.ask(mainChannel, true)
	if err != nil {
		return false
	}
	report.ProtocolName = "SPICE (TLS)"
	if got.keyBits > 0 && hasPassword(got) {
		report.TLS.Notes = append(report.TLS.Notes, "SPICE's login encrypts the password with a "+strconv.Itoa(got.keyBits)+"-bit RSA key, which is weak. TLS protects it here.")
	}
	return true
}

// Scanner holds the settings for scanning one server.
type Scanner struct {
	// Address is the "ip:port" to connect to.
	Address string

	// Timeout is how long to wait for each connection and answer.
	Timeout time.Duration

	// Via is how the connections are opened (package connect): nil for the
	// ordinary way, from this machine's own network.
	Via connect.Way
}

// Answers says whether the server answers in SPICE without TLS, or is waiting for TLS.
func (s *Scanner) Answers() (plain, usesTLS bool) {
	_, err := s.ask(mainChannel, false)
	return err == nil, errors.Is(err, errTLS)
}

// Scan asks the server for each channel without TLS. usesTLS is true if it may be waiting for TLS
// instead. The report then says what happened without it.
func (s *Scanner) Scan() (report *spicereport.Report, usesTLS bool) {
	report = &spicereport.Report{Channels: []spicereport.Channel{}, Logins: []settingreport.Algorithm{}, Notes: []string{}, Problems: []string{}}
	problem := func(text string) {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NotTested)
		report.Problems = append(report.Problems, text)
	}
	for _, channel := range channels {
		got, err := s.ask(channel.number, false)
		switch {
		case err == nil && got.code == answerOK:
			report.Channels = append(report.Channels, spicereport.Channel{Name: channel.name, Unencrypted: true})
			if len(report.Logins) == 0 {
				report.Logins = loginsOf(got)
				if hasPassword(got) {
					report.RSAKeyBits = scalar.Bits(got.keyBits)
				}
			}
		case err == nil && got.code == answerNeedsTLS:
			report.Channels = append(report.Channels, spicereport.Channel{Name: channel.name})
		case err == nil:
			problem("the server answered a request for a connection (" + channel.name + ") with error " + strconv.FormatUint(uint64(got.code), 10))
		case channel.number == mainChannel:
			// Any server has this one. Some hang up on what is not TLS.
			problem(connect.Explain(err))
			return report, errors.Is(err, errTLS) || hungUp(err)
		case hungUp(err): // the virtual machine has no such channel
		default:
			problem("the server did not answer every request for a connection: " + connect.Explain(err))
			return report, false
		}
		if err == nil {
			report.ServerDetected, report.Version = true, got.version
		}
	}
	if report.RSAKeyBits > 0 {
		report.Notes = append(report.Notes, "Hordwise cannot tell whether the server asks for a password, as it does not log in.")
	}
	return report, false
}

func hungUp(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET)
}

// hasPassword says whether a password is a way to log in. An old server does not name the ways, and has
// only that one.
func hasPassword(got answer) bool {
	return got.capabilities&canPassword != 0 || got.capabilities&canSelectLogin == 0
}

// loginsOf reads the ways to log in.
func loginsOf(got answer) []settingreport.Algorithm {
	logins := []settingreport.Algorithm{}
	if hasPassword(got) {
		logins = append(logins, spicereport.PasswordLogin(got.keyBits))
	}
	if got.capabilities&canSASL != 0 {
		logins = append(logins, settingreport.Algorithm{Name: spicereport.SASL, Primitives: []string{}})
	}
	return logins
}

// ask requests one channel on a connection of its own, which it then closes.
func (s *Scanner) ask(number byte, insideTLS bool) (answer, error) {
	timeout := s.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	conn, err := connect.Dial(s.Via, "tcp", s.Address, timeout)
	if err != nil {
		return answer{}, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return answer{}, err
	}
	var stream net.Conn = conn
	if insideTLS {
		// The certificate was read by the scan. Here it does not matter whose it is.
		stream = tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: tlsscan.EveryGoCipherSuite()})
	}
	if _, err := stream.Write(request(number)); err != nil {
		return answer{}, err
	}
	return readAnswer(stream)
}
