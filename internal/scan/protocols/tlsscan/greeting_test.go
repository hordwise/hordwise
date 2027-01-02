package tlsscan

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/scan/protocols/starttls"
)

// startMailServer starts an SMTP server with TLS that waits before it greets, for as long
// as delay says for that connection (the first is 1). It counts the connections.
func startMailServer(t *testing.T, delay func(connection int32) time.Duration) (string, *atomic.Int32) {
	t.Helper()
	config := testServerConfig(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	connections := new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wait := delay(connections.Add(1))
			go func() {
				defer conn.Close()
				time.Sleep(wait)
				reader := bufio.NewReader(conn)
				for _, reply := range []string{"220 mail.example ESMTP\r\n", "250-mail.example\r\n250 STARTTLS\r\n", "220 go ahead\r\n"} {
					if _, err := conn.Write([]byte(reply)); err != nil {
						return
					}
					if strings.HasPrefix(reply, "220 go") {
						break
					}
					if _, err := reader.ReadString('\n'); err != nil {
						return
					}
				}
				_ = tls.Server(conn, config).Handshake()
			}()
		}
	}()
	return listener.Addr().String(), connections
}

func mailScanner(address string, timeout time.Duration) *Scanner {
	return &Scanner{Address: address, Host: "localhost", Timeout: timeout, ServerSpeaksFirst: starttls.ServerSpeaksFirst(starttls.SMTP),
		Prepare: func(conn net.Conn) (net.Conn, error) { return starttls.Negotiate(conn, starttls.SMTP, "") }}
}

// TestSlowGreetings: a server that is slow to greet now and then, in the middle of the scan
// too, is scanned in full, with nothing to report about it.
func TestSlowGreetings(t *testing.T) {
	quick, _ := startMailServer(t, func(int32) time.Duration { return 0 })
	want := mailScanner(quick, 2*time.Second).Scan()
	address, _ := startMailServer(t, func(connection int32) time.Duration {
		if connection%10 == 2 || connection == 1 {
			return 600 * time.Millisecond
		}
		return 0
	})
	got := mailScanner(address, 400*time.Millisecond).Scan()
	if len(got.Problems) != 0 || len(got.Incomplete) != 0 {
		t.Errorf("problems %q, incomplete %v", got.Problems, got.Incomplete)
	}
	if len(want.KeyEstablishment.TLS13Groups) == 0 || len(got.KeyEstablishment.TLS13Groups) != len(want.KeyEstablishment.TLS13Groups) {
		t.Errorf("%d groups, want %d", len(got.KeyEstablishment.TLS13Groups), len(want.KeyEstablishment.TLS13Groups))
	}
}

// TestOneGreetingLost: one greeting that never comes costs a server that always greets late no
// more than that connection.
func TestOneGreetingLost(t *testing.T) {
	quick, _ := startMailServer(t, func(int32) time.Duration { return 0 })
	want := mailScanner(quick, 2*time.Second).Scan()
	address, _ := startMailServer(t, func(connection int32) time.Duration {
		if connection == 6 {
			return 4 * time.Second
		}
		return 400 * time.Millisecond
	})
	got := mailScanner(address, 300*time.Millisecond).Scan()
	if len(got.KeyEstablishment.TLS13Groups) != len(want.KeyEstablishment.TLS13Groups) || len(got.CipherSuites) != len(want.CipherSuites) {
		t.Errorf("%d groups and %d lists of suites, want %d and %d: %q", len(got.KeyEstablishment.TLS13Groups), len(got.CipherSuites),
			len(want.KeyEstablishment.TLS13Groups), len(want.CipherSuites), got.Problems)
	}
}

// TestExpectsGreeting: when the longer wait stops.
func TestExpectsGreeting(t *testing.T) {
	for _, c := range []struct {
		greeted   bool
		ungreeted int
		want      bool
	}{{false, 0, true}, {false, 1, false}, {true, 0, true}, {true, 2, true}, {true, 3, false}} {
		if got := (&Scanner{greeted: c.greeted, ungreeted: c.ungreeted}).expectsGreeting(); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// TestResetBeforeGreeting: the reason the connection gave is kept, not what a second read says.
func TestResetBeforeGreeting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	connected := make(chan struct{})
	go func() {
		if conn, err := listener.Accept(); err == nil {
			<-connected
			_ = conn.(*net.TCPConn).SetLinger(0) // closing then resets the connection
			conn.Close()
		}
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	close(connected)
	s := &Scanner{Timeout: time.Second}
	_, err = s.awaitGreeting(conn).Read(make([]byte, 1))
	if err == nil || errors.Is(err, io.EOF) || !s.expectsGreeting() {
		t.Errorf("error %v, still expected %v", err, s.expectsGreeting())
	}
}

// TestNoGreeting: a server that never greets costs the long wait once.
func TestNoGreeting(t *testing.T) {
	address, connections := startMailServer(t, func(int32) time.Duration { return time.Minute })
	started := time.Now()
	s := mailScanner(address, 100*time.Millisecond)
	report := s.Scan()
	// 0.6 seconds once, then 0.1 for each connection.
	if most := 600*time.Millisecond + time.Duration(connections.Load())*300*time.Millisecond; time.Since(started) > most {
		t.Errorf("took %v for %d connections", time.Since(started), connections.Load())
	}
	if s.expectsGreeting() || len(report.Problems) == 0 || connections.Load() > 13 {
		t.Errorf("still expected: %v, problems %q, %d connections", s.expectsGreeting(), report.Problems, connections.Load())
	}
}

// TestGreetedConn: the byte that was read comes first, and once.
func TestGreetedConn(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	go func() { _, _ = theirs.Write([]byte("20 ok\r\n")); theirs.Close() }()
	conn := &greetedConn{Conn: ours, first: []byte("2")}
	if n, err := conn.Read(nil); n != 0 || err != nil {
		t.Errorf("reading nothing: %d, %v", n, err)
	}
	if line, err := bufio.NewReader(conn).ReadString('\n'); line != "220 ok\r\n" || err != nil {
		t.Errorf("%q, %v", line, err)
	}
}
