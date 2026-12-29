package connect

import (
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRefusedAndNoRoute(t *testing.T) {
	for name, c := range map[string]struct {
		err              error
		refused, noRoute bool
	}{
		"refused":                  {syscall.ECONNREFUSED, true, false},
		"refused, Windows":         {windowsRefused, true, false},
		"no route":                 {syscall.EHOSTUNREACH, false, true},
		"no network":               {syscall.ENETUNREACH, false, true},
		"no route, Windows":        {windowsHostUnreachable, false, true},
		"timeout":                  {os.ErrDeadlineExceeded, false, false},
		"reset":                    {syscall.ECONNRESET, false, false},
		"the words, not the error": {errors.New("connection refused"), false, false},
	} {
		err := &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", c.err)}
		if Refused(err) != c.refused || NoRoute(err) != c.noRoute {
			t.Errorf("%s: refused %v, no route %v", name, Refused(err), NoRoute(err))
		}
	}
	if Refused(nil) || NoRoute(nil) {
		t.Error("no error is neither")
	}
}

func TestExplain(t *testing.T) {
	failed := func(op string, err error) error { return &net.OpError{Op: op, Err: err} }
	for name, c := range map[string]struct {
		err  error
		want string // what comes before the error's own words
	}{
		"refused":      {failed("dial", syscall.ECONNREFUSED), NotListening + ": "},
		"no route":     {failed("dial", syscall.EHOSTUNREACH), Unreachable + " ("},
		"silent":       {failed("dial", os.ErrDeadlineExceeded), Unreachable + " ("},
		"another":      {failed("dial", errors.New("odd")), ""},
		"while read":   {failed("read", syscall.ECONNREFUSED), ""},
		"no such type": {errors.New("odd"), ""},
	} {
		if got := Explain(c.err); !strings.HasPrefix(got, c.want+c.err.Error()) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// What this system really says of a port that nothing listens on.
func TestRefusedByAClosedPort(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	if _, err := Dial(nil, "tcp", address, 10*time.Second); !Refused(err) {
		t.Errorf("a closed port: %v", err)
	}
}
