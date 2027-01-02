package scanner

import (
	"net"
	"testing"
	"time"
)

// TestRustDeskIsRecognised by what a computer sends at once, on a port that is no protocol's. Nobody
// names it.
func TestRustDeskIsRecognised(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("\x48\x4a\x10\x0a\x06abcdef\x12\x06123456"))
			_ = conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	report, err := Scan(Options{Host: "127.0.0.1", Port: port, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if report.RustDesk == nil || report.TLS != nil || report.Protocol != "rustdesk" || report.ProtocolName != "RustDesk direct IP access" || report.RustDesk.Kind != "computer" {
		t.Errorf("%+v", report)
	}
}
