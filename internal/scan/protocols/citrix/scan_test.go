package citrix

import (
	"net"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
)

// serve sends first to each connection, and then keeps it open if it is to hang.
func serve(t *testing.T, first string, hang bool) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte(first))
			if hang {
				t.Cleanup(func() { conn.Close() })
			} else {
				conn.Close()
			}
		}
	}()
	return listener.Addr().String()
}

// TestScan: the greeting once is enough, and anything else is a problem, without a wait for more.
func TestScan(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		first string
		hang  bool
		want  bool
	}{
		"Citrix":          {greeting + greeting, true, true},
		"greeted once":    {greeting, true, true},
		"hung up after":   {greeting, false, true},
		"SSH":             {"SSH-2.0-OpenSSH_10.2\r\n", true, false},
		"another, short":  {"\x7fA", true, false},
		"the start of it": {greeting[:4], false, false},
		"nothing":         {"", true, false},
	} {
		report := &netreport.Service{}
		Scanning{}.Scan(report, protocol.Target{Address: serve(t, c.first, c.hang), Timeout: 300 * time.Millisecond})
		found := report.Citrix
		if found.ServerDetected != c.want || (len(found.Problems) == 0) != c.want || (len(found.Incomplete) == 0) != c.want {
			t.Errorf("%s: %+v", name, found)
		}
	}
}
