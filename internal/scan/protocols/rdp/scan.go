// Package rdp asks a Remote Desktop server whether it accepts the encryption that Remote Desktop
// had before it used TLS (see package rdpreport), and which ciphers.
//
// A server can accept it beside TLS, and a scan that offers TLS would never know. It names the
// cipher in the clear, before any login, and a scan goes no further. An answer names only what the
// server chose, which means that each cipher takes a connection of its own.
//
// The TLS of the same server is scanned as that of any service that starts in plain text (package
// starttls).
package rdp

import (
	"errors"
	"io"
	"slices"
	"syscall"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/rdpreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/util/connect"
)

// Scanner holds the settings for asking one server.
type Scanner struct {
	// Address is the "ip:port" to connect to.
	Address string

	// Timeout is how long to wait for each connection and answer.
	Timeout time.Duration

	// Via is how the connections are opened (package connect): nil for the
	// ordinary way, from this machine's own network.
	Via connect.Way
}

// method is a cipher with its number in the messages.
type method struct {
	number    uint32
	algorithm settingreport.Algorithm
}

// methods are the ciphers to ask for, the strongest first.
var methods = []method{
	{tripleDES, rdpreport.TripleDES},
	{rc4With128, rdpreport.RC4With128},
	{rc4With56, rdpreport.RC4With56},
	{rc4With40, rdpreport.RC4With40},
}

// publicKeyNote is why the server's own certificate says nothing.
const publicKeyNote = "Remote Desktop's own encryption does not prove who the server is. Its certificate is usually signed with a key that Microsoft has published."

// errRefused is a server that does not accept Remote Desktop's own encryption.
var errRefused = errors.New("refused")

// Scan asks the server. The report is nil if it refuses Remote Desktop's own encryption, and err says
// why it could not be asked at all.
func (s *Scanner) Scan() (report *rdpreport.Report, err error) {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	report = &rdpreport.Report{Ciphers: []settingreport.Algorithm{}, Notes: []string{}, Problems: []string{}}
	// problem says what was not learnt, once.
	problem := func(text string) {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NotTested)
		if !slices.Contains(report.Problems, text) {
			report.Problems = append(report.Problems, text)
		}
	}
	accepted, silent := false, false
	for _, method := range methods {
		chosen, reached, err := s.ask(method.number)
		switch {
		case errors.Is(err, errRefused):
			return nil, nil
		case !reached && !accepted:
			return nil, err
		}
		accepted = true
		switch {
		case err == nil:
			report.RSAKeyBits = max(report.RSAKeyBits, scalar.Bits(chosen.keyBits))
			if !add(report, chosen.method) {
				problem("the server chose a cipher that Hordwise does not know")
			}
		case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
			// It hangs up on a cipher that it does not allow.
		default:
			problem("the server did not say whether it accepts " + method.algorithm.Name + " and any weaker cipher: " + connect.Explain(err))
			silent = true
		}
		if silent {
			break // the others would only take as long again
		}
	}
	if len(report.Ciphers) == 0 && len(report.Problems) == 0 {
		problem("the server accepts Remote Desktop's own encryption, but refused every cipher offered")
	}
	if rdpreport.Encrypts(report.Ciphers) {
		report.Notes = append(report.Notes, publicKeyNote)
	}
	return report, nil
}

// add puts what the server chose in the report, once, and says whether it is known. A server can
// choose another than the one offered, or none at all.
func add(report *rdpreport.Report, number uint32) bool {
	algorithm := rdpreport.Unencrypted
	if number != 0 {
		i := slices.IndexFunc(methods, func(m method) bool { return m.number == number })
		if i < 0 {
			return false
		}
		algorithm = methods[i].algorithm
	}
	if !slices.ContainsFunc(report.Ciphers, func(a settingreport.Algorithm) bool { return a.Name == algorithm.Name }) {
		algorithm.Primitives = slices.Clone(algorithm.Primitives)
		report.Ciphers = append(report.Ciphers, algorithm)
	}
	return true
}

// ask offers one cipher on a connection of its own. reached is true once the server has agreed to
// use its own encryption, and err is then about the cipher.
func (s *Scanner) ask(method uint32) (chosen choice, reached bool, err error) {
	conn, err := connect.Dial(s.Via, "tcp", s.Address, s.Timeout)
	if err != nil {
		return choice{}, false, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(s.Timeout)); err != nil {
		return choice{}, false, err
	}
	if _, err := conn.Write(connectionRequest); err != nil {
		return choice{}, false, err
	}
	body, err := readPacket(conn)
	if err != nil {
		return choice{}, false, err
	}
	accepted, err := readConfirm(body)
	if err != nil {
		return choice{}, false, err
	}
	if !accepted {
		return choice{}, false, errRefused
	}
	if _, err := conn.Write(clientSettings(method)); err != nil {
		return choice{}, true, err
	}
	if body, err = readPacket(conn); err != nil {
		return choice{}, true, err
	}
	chosen, err = readChoice(body)
	return chosen, true, err
}
