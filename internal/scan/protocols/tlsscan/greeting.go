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

// awaitGreeting waits for the first byte the server sends, and returns a connection to read
// the whole greeting from, with the usual time to do it in. If nothing comes, the connection
// is returned as it is: its time is up, and reading from it says so.
func (s *Scanner) awaitGreeting(conn net.Conn) net.Conn {
	if s.neverGreeted {
		return conn
	}
	if err := conn.SetDeadline(time.Now().Add(s.slowTimeout())); err != nil {
		return conn
	}
	first := make([]byte, 1)
	n, err := conn.Read(first)
	if n == 0 {
		s.neverGreeted = isSilence(err)
		return conn
	}
	// Setting it can only fail on a closed connection, which the next read will report.
	_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	return &greetedConn{Conn: conn, first: first}
}

// greetedConn is a connection whose first byte has been read already.
type greetedConn struct {
	net.Conn
	first []byte // what is left to hand over
}

func (c *greetedConn) Read(into []byte) (int, error) {
	if len(c.first) > 0 && len(into) > 0 {
		n := copy(into, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	return c.Conn.Read(into)
}
