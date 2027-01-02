package scanner

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// spiceServer answers anything that is not SPICE with an error, and SPICE with "TLS is required". It
// takes the first free port from this one on, or any for 0.
func spiceServer(t *testing.T, from int) string {
	t.Helper()
	for port := from; port < from+100; port++ {
		listener, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					first := make([]byte, 4)
					if _, err := io.ReadFull(conn, first); err != nil {
						return
					}
					code := byte(2)
					if string(first) == "REDQ" {
						code = 5
					}
					answer := append([]byte("REDQ\x02\x00\x00\x00\x02\x00\x00\x00\xb2\x00\x00\x00"), make([]byte, 178)...)
					answer[16] = code
					_, _ = conn.Write(answer)
					_, _ = io.Copy(io.Discard, conn)
				}()
			}
		}()
		_, got, _ := net.SplitHostPort(listener.Addr().String())
		return got
	}
	t.Skip("no port is free")
	return ""
}

// TestSPICEIsRecognised on a port of no protocol's, by its answer to TLS, and on VNC's. Nobody names it.
func TestSPICEIsRecognised(t *testing.T) {
	t.Parallel()
	for _, from := range []int{0, 5900} {
		report, err := Scan(Options{Host: "127.0.0.1", Port: spiceServer(t, from), Timeout: time.Second})
		if err != nil {
			t.Errorf("from %d: %v", from, err)
			continue
		}
		if report.SPICE == nil || report.VNC != nil || report.TLS != nil || !report.SPICE.ServerDetected || report.Protocol != "spice" || report.ProtocolName != "SPICE" || report.ProtocolDetection != fromItsAnswer {
			t.Errorf("from %d: %+v", from, report)
		}
	}
}
