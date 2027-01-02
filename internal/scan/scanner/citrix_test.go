package scanner

import (
	"net"
	"testing"
	"time"
)

// TestCitrixIsRecognised by what it sends at once, on a port that is no protocol's. Nobody names it.
func TestCitrixIsRecognised(t *testing.T) {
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
			_, _ = conn.Write([]byte("\x7f\x7fICA\x00\x7f\x7fICA\x00"))
			_ = conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	report, err := Scan(Options{Host: "127.0.0.1", Port: port, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if report.Citrix == nil || !report.Citrix.ServerDetected || report.TLS != nil || report.Protocol != "citrix" || report.ProtocolName != "Citrix desktop (ICA)" {
		t.Errorf("%+v", report)
	}
}
