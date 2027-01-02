package scanner

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/scan/protocols/starttls"
)

// TestPort4000IsAsked: the port is NoMachine's, and many a web developer's. Only a server that answers as
// NoMachine is taken for it.
func TestPort4000IsAsked(t *testing.T) {
	t.Parallel()
	for answer, want := range map[string]string{
		"NXD-10.3.10\n":                      starttls.NoMachine,
		"HTTP/1.1 400 Bad Request\r\n\r\n":   "",
		"\x15\x03\x01\x00\x02\x02\x46":       "", // a TLS server's alert
		"":                                   "", // it hangs up
		strings.Repeat("no line ends ", 999): "",
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			if said, _ := bufio.NewReader(conn).ReadString('\n'); strings.HasPrefix(said, "NXSH-") {
				_, _ = io.WriteString(conn, answer)
			}
		}()
		protocol, startTLS, how, err := detectProtocol(nil, listener.Addr().String(), "4000", 500*time.Millisecond)
		if err != nil || protocol != ProtocolTLS || startTLS != want {
			t.Errorf("%.20q: %q/%q, %v", answer, protocol, startTLS, err)
		}
		if confirmed := how == netreport.ConfirmedFromPort(starttls.NoMachine); confirmed != (want != "") {
			t.Errorf("%.20q: detected by %q", answer, how)
		}
	}
}
