// Package smb scans a file server (SMB, TCP port 445): which versions it accepts, what signs the
// messages of each, and which ciphers it has.
//
// The server says all that in its first reply, before any login, and a scan sends nothing else. A
// reply names only what the server chose, so each question takes a connection of its own:
//
//  1. SMB 1, alone.
//  2. SMB 3.1.1 with all the ciphers, then without the one it chose, until it chooses none. The
//     same for what signs its messages.
//  3. SMB 3.0 and 3.0.2, then SMB 2.0.2 and 2.1. Each pair uses the same cryptography.
//
// Whether the server insists on encryption shows only after a login, and is not looked at.
package smb

import (
	"errors"
	"io"
	"slices"
	"syscall"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/util/connect"
)

// Scanner holds the settings for scanning one file server.
type Scanner struct {
	// Address is the "ip:port" to connect to.
	Address string

	// Timeout is how long to wait for each connection and reply.
	Timeout time.Duration

	// Via is how the connections are opened (package connect): nil for the
	// ordinary way, from this machine's own network.
	Via connect.Way
}

// numbered is an algorithm with its number in SMB 3.1.1.
type numbered struct {
	id        uint16
	algorithm settingreport.Algorithm
}

// The algorithms to ask for, the strongest first. Windows and Samba take their own favourite.
var (
	ciphers = []numbered{{4, smbreport.AES256GCM}, {3, smbreport.AES256CCM}, {2, smbreport.AES128GCM}, {1, smbreport.AES128CCM}}
	signing = []numbered{{2, settingreport.Algorithm{Name: "AES-GMAC"}}, {1, settingreport.Algorithm{Name: aesCMAC}}, {0, settingreport.Algorithm{Name: hmacSHA256}}}
)

// What signs the messages of the versions with no choice. SMB 3.1.1 uses AES-CMAC too if the
// server does not say, as it had no choice before Windows Server 2022.
const (
	aesCMAC    = "AES-CMAC"
	hmacSHA256 = "HMAC-SHA-256"
)

// Scan asks the server and returns the report. Problems are listed in
// the report rather than stopping the scan.
func (s *Scanner) Scan() *smbreport.Report {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	scan := &scan{Scanner: s, report: &smbreport.Report{
		Versions: []settingreport.Algorithm{}, Ciphers: []settingreport.Algorithm{}, Notes: []string{}, Problems: []string{},
	}}
	scan.run()
	return scan.report
}

// scan is one scan under way.
type scan struct {
	*Scanner
	report *smbreport.Report

	// closed is true if the server hung up on an offer without a word. That is how some refuse a
	// version, which can be told only once it has answered another.
	closed bool

	// stopped is true once a connection could not be made, which ends the scan.
	stopped bool
}

func (s *scan) run() {
	old := s.acceptsSMB1()
	s.readSMB311()
	if reply, ok := s.ask(offer{versions: []uint16{smb300, smb302}}); ok {
		s.addVersion(smbreport.Version30, aesCMAC)
		if reply.canEncrypt && !slices.ContainsFunc(s.report.Ciphers, func(c settingreport.Algorithm) bool { return c.Name == smbreport.AES128CCM.Name }) {
			s.addCipher(smbreport.AES128CCM)
		}
	}
	if _, ok := s.ask(offer{versions: []uint16{smb202, smb210}}); ok {
		s.addVersion(smbreport.Version2, hmacSHA256)
	}
	if old {
		s.addVersion(smbreport.Version1, "MD5")
	}

	if !s.report.ServerDetected {
		if s.closed {
			s.problem(coverage.NoAnswer, "the server did not answer like a file server: it closed the connection")
		}
		return
	}
	if len(s.report.Versions) > 0 {
		s.report.Notes = append(s.report.Notes, "Hordwise did not log in, and cannot tell whether the server requires encryption.")
	}
}

// readSMB311 finds what signs SMB 3.1.1's messages and its ciphers, if the server accepts it.
func (s *scan) readSMB311() {
	offered := offer{versions: []uint16{smb311}, ciphers: numbers(ciphers), signing: numbers(signing)}
	first, ok := s.ask(offered)
	if !ok {
		return
	}

	for reply := first; ok && reply.hasCipher; {
		i := slices.Index(offered.ciphers, reply.cipher)
		if i < 0 {
			break // not one of those offered: a faulty server, which would be asked for ever
		}
		offered.ciphers = slices.Delete(offered.ciphers, i, i+1)
		s.addCipher(algorithm(ciphers, reply.cipher))
		if len(offered.ciphers) == 0 {
			break
		}
		reply, ok = s.ask(offered)
	}

	signs := []string{}
	offered.ciphers, ok = numbers(ciphers), true
	for reply := first; ok && reply.hasSigning; {
		i := slices.Index(offered.signing, reply.signing)
		if i < 0 {
			break // likewise. Windows names one even if it has none of those offered
		}
		offered.signing = slices.Delete(offered.signing, i, i+1)
		signs = append(signs, algorithm(signing, reply.signing).Name)
		if len(offered.signing) == 0 {
			break
		}
		reply, ok = s.ask(offered)
	}
	if len(signs) == 0 {
		signs = []string{aesCMAC}
	}
	s.addVersion(smbreport.Version311, signs...)
}

// numbers are those of the algorithms, and algorithm is the one with a number.
func numbers(of []numbered) []uint16 {
	ids := []uint16{}
	for _, n := range of {
		ids = append(ids, n.id)
	}
	return ids
}

func algorithm(of []numbered, id uint16) settingreport.Algorithm {
	return of[slices.IndexFunc(of, func(n numbered) bool { return n.id == id })].algorithm
}

func (s *scan) addVersion(name string, signs ...string) {
	s.report.Versions = append(s.report.Versions, settingreport.Algorithm{Name: name, Primitives: signs})
}

func (s *scan) addCipher(cipher settingreport.Algorithm) {
	cipher.Primitives = slices.Clone(cipher.Primitives)
	s.report.Ciphers = append(s.report.Ciphers, cipher)
}

// ask sends one offer of SMB 2 or 3. ok is false if the server did not accept it.
func (s *scan) ask(o offer) (reply answer, ok bool) {
	data, ok := s.exchange(o.message())
	if !ok {
		return answer{}, false
	}
	reply, err := readAnswer(data)
	var status statusError
	if err == nil || errors.As(err, &status) {
		s.report.ServerDetected = true
	}
	switch {
	case err == nil:
		// A server must choose one of the versions offered.
		return reply, slices.Contains(o.versions, reply.version)
	case status == statusNotSupported:
		return answer{}, false
	}
	s.problem(coverage.NotTested, "an offer was not understood, or was refused: "+err.Error())
	return answer{}, false
}

func (s *scan) acceptsSMB1() bool {
	data, ok := s.exchange(message1())
	if !ok {
		return false
	}
	accepted, err := readAnswer1(data)
	if err != nil {
		s.problem(coverage.NotTested, "an offer was not understood, or was refused: "+err.Error())
		return false
	}
	s.report.ServerDetected = true
	return accepted
}

// exchange sends a message on a connection of its own, and reads the reply. ok is false if there
// was none.
func (s *scan) exchange(message []byte) (reply []byte, ok bool) {
	if s.stopped {
		return nil, false
	}
	conn, err := connect.Dial(s.Via, "tcp", s.Address, s.Timeout)
	if err != nil {
		s.stopped = true
		s.problem(coverage.ConnectionFailed, connect.Explain(err))
		return nil, false
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(s.Timeout)); err == nil {
		err = send(conn, message)
	}
	if err == nil {
		reply, err = receive(conn)
	}
	switch {
	case err == nil:
		return reply, true
	case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
		s.closed = true
	case errors.Is(err, errNotSMB):
		s.problem(coverage.NotTested, "the server did not answer like a file server: "+err.Error())
	default:
		s.problem(coverage.NoAnswer, connect.Explain(err))
	}
	return nil, false
}

// problem adds a problem once, with the word for what the scan missed.
func (s *scan) problem(missed, text string) {
	s.report.Incomplete = coverage.Add(s.report.Incomplete, missed)
	if !slices.Contains(s.report.Problems, text) {
		s.report.Problems = append(s.report.Problems, text)
	}
}
