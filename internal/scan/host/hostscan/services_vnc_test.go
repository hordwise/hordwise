package hostscan

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/vncreport"
)

// vncServer answers as a VNC server of the version that offers the types, or that turns everyone away if
// there are none, and counts the connections.
func vncServer(t *testing.T, version string, types ...byte) (address string, count *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	count = new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			go func() {
				defer conn.Close()
				io.WriteString(conn, "RFB "+version+"\n")
				if _, err := io.CopyN(io.Discard, conn, 12); err != nil {
					return
				}
				if len(types) == 0 {
					const reason = "Too many security failures"
					conn.Write(append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(reason))), reason...))
					return
				}
				conn.Write(append([]byte{byte(len(types))}, types...))
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	return listener.Addr().String(), count
}

// TestVNCIsAskedOnce: some servers block an address after five connections, so that neither the lack of
// TLS nor the names of a web server make the scan connect again.
func TestVNCIsAskedOnce(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		protocol string
		most     int32
	}{{"vnc", 1}, {"auto", 2}} { // the other connection listens for the greeting
		address, count := vncServer(t, "003.008", vncreport.TypePassword)
		service := tcpService(address)
		service.Protocol = c.protocol
		refused := probeService(service, "test-machine")
		probeSites(service, []string{"a.example", "b.example"}, "test-machine", refused)
		if refused || service.NotChecked != "" || service.TLS != nil || service.VNC == nil || service.VNC.SecurityTypes[0].Name != "VNC password" {
			t.Errorf("%s: %+v", c.protocol, service)
		}
		if got := count.Load(); got > c.most {
			t.Errorf("%s: %d connections", c.protocol, got)
		}
	}
}

func TestVNCServerRefuses(t *testing.T) {
	t.Parallel()
	address, count := vncServer(t, "003.008")
	service := tcpService(address)
	service.Protocol = "vnc"
	if probeService(service, "test-machine") || service.VNC != nil || service.NotChecked != vncreport.RefusedProblem+" (Too many security failures)" {
		t.Errorf("%+v", service)
	}
	if count.Load() != 1 {
		t.Errorf("%d connections", count.Load())
	}
	if got := noSecurityTypes(&vncreport.Report{}); !strings.Contains(got, "no security types") {
		t.Error(got)
	}
}

// TestScreenSharing: a Mac is known by its version, and nothing is said of a port that is closed.
func TestScreenSharing(t *testing.T) {
	t.Parallel()
	mac, _ := vncServer(t, "003.889", vncreport.TypeAppleSRP)
	if service, listening := screenSharing(mac); !listening || service.Application != "Screen Sharing" || service.VNC == nil || service.Port == 0 {
		t.Errorf("a Mac: %v %+v", listening, service)
	}
	other, _ := vncServer(t, "003.008", vncreport.TypePassword)
	if service, listening := screenSharing(other); !listening || service.Application != "" || service.VNC == nil {
		t.Errorf("another server: %v %+v", listening, service)
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if _, listening := screenSharing(closed.Addr().String()); listening {
		t.Error("a closed port is listed")
	}
}
