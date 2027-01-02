package tlsscan

// This file waits for the greeting of a server that speaks first, such as a mail server.
//
// Many of them look the client's address up before they greet, and some pause on purpose
// to put off senders of spam. That can take longer than a reply should, and not only the
// first time: the answer to a lookup is remembered for a while, then asked for again. Each
// connection therefore gives the greeting longer, and everything after it the usual time.

import (
	"net"
	"time"
)

// maxUngreeted is how many greetings in a row can be missing before a server that has greeted
// before is given no more time than any other. One can be lost to chance.
const maxUngreeted = 3

// expectsGreeting says whether a greeting is still worth the longer wait. It is not if the first
// one never came, so a server that never greets costs that wait once.
func (s *Scanner) expectsGreeting() bool {
	return s.ungreeted == 0 || s.greeted && s.ungreeted < maxUngreeted
}

// awaitGreeting waits for the first byte the server sends, and returns a connection to read
// the whole greeting from, with the usual time to do it in. If nothing comes, reading from
// that connection gives the reason.
func (s *Scanner) awaitGreeting(conn net.Conn) net.Conn {
	if !s.expectsGreeting() {
		return conn
	}
	if err := conn.SetDeadline(time.Now().Add(s.slowTimeout())); err != nil {
		return conn
	}
	first := make([]byte, 1)
	n, err := conn.Read(first)
	if n == 0 {
		if isSilence(err) {
			s.ungreeted++
		}
		return &greetedConn{Conn: conn, err: err}
	}
	s.greeted, s.ungreeted = true, 0
	// Setting it can only fail on a closed connection, which the next read will report.
	_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	return &greetedConn{Conn: conn, first: first}
}

// greetedConn is a connection whose first byte has been read already, or could not be.
type greetedConn struct {
	net.Conn
	first []byte // what is left to hand over
	err   error  // why it could not be read. Reading again can give another reason, such as EOF.
}

func (c *greetedConn) Read(into []byte) (int, error) {
	if len(c.first) > 0 && len(into) > 0 {
		n := copy(into, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(into)
}
