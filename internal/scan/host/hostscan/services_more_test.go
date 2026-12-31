package hostscan

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
)

// tcpService is a service to connect to at an address ("127.0.0.1:443").
func tcpService(address string) *collecting.ProbeTarget {
	at, _ := net.ResolveTCPAddr("tcp", address)
	return &collecting.ProbeTarget{ReportService: servicereport.Service{Address: "127.0.0.1", Port: at.Port, Transport: netreport.TransportTCP, Protocol: "auto"}}
}

// TestJavaHomes: the folders of one kind of server, in one place, each once.
func TestJavaHomes(t *testing.T) {
	service := func(application, home, container string) collecting.ProbeTarget {
		return collecting.ProbeTarget{Home: home, ReportService: servicereport.Service{Application: application, Container: container}}
	}
	services := []collecting.ProbeTarget{service("Tomcat", "/a", ""), service("Tomcat", "/a", ""), service("Tomcat", "", ""), service("Jetty", "/j", ""),
		service("Tomcat", "/b", ""), service("Tomcat", "/c", "web"), service("Tomcat", "/d", "")}
	roots := []string{"/", "/", "/", "/", "/", "/", "/elsewhere"}
	if got := javaHomes(services, roots, "/", "", "Tomcat"); !reflect.DeepEqual(got, []string{"/a", "/b"}) {
		t.Errorf("got %q", got)
	}
}

// TestWebNamesOfCertificates: the names in a certificate are tried on the
// ports its service listens on, if that is where the certificate is.
func TestWebNamesOfCertificates(t *testing.T) {
	certificate := func(container, name, use, host string) certreport.MachineCertificate {
		return certreport.MachineCertificate{Container: container, DNSNames: []string{name}, UsedBy: []certreport.Service{{Use: use, Ports: []int{443}, Host: host}}}
	}
	names := webNames(t.TempDir(), []certreport.MachineCertificate{
		certificate("", "a.example", machinereport.UseListening, ""), certificate("", "b.example", machinereport.UseListening, "site.example"),
		certificate("", "stopped.example", machinereport.UseNotSeen, ""), certificate("web", "inside.example", machinereport.UseListening, ""),
	}, "", nil, nil)
	if len(names) != 1 || fmt.Sprint(names[443].Names) != "[a.example b.example site.example]" {
		t.Errorf("got %+v", names[443])
	}
}

// TestNotTLSIsSettled: a port that answers as something else is not asked
// again, and the report says what it is.
func TestNotTLSIsSettled(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() { // enough of an SSH server to be known as one
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			io.WriteString(conn, "SSH-2.0-test\r\n")
			io.CopyN(io.Discard, conn, 8)
			conn.Close()
		}
	}()
	service := tcpService(listener.Addr().String())
	if probeService(service, "test-machine") || service.TLS != nil {
		t.Errorf("%+v", service)
	}
	before := service.NotChecked
	if !strings.HasPrefix(before, "not TLS (") {
		t.Errorf("not checked: %q", before)
	}
	probeSites(service, []string{"a.example"}, "test-machine", false)
	if service.TLS != nil || service.NotChecked != before || len(service.NamesSkipped) != 0 {
		t.Errorf("after the names: %+v", service)
	}
}

// TestRefusedByEveryName: where no name is answered, the first reason stands
// and no name is listed by itself.
func TestRefusedByEveryName(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	service := tcpService(address)
	service.NotChecked = "the first reason"
	probeSites(service, []string{"test-machine", "a.example"}, "test-machine", true)
	if service.TLS != nil || service.NotChecked != "the first reason" || len(service.NamesSkipped) != 0 {
		t.Errorf("%+v", service)
	}
}

// TestRefusedText: what the scan saw is said, without its general words.
func TestRefusedText(t *testing.T) {
	for problem, want := range map[string]string{
		"": "no TLS connection was accepted",
		"it stopped, so the results may be incomplete: connection reset": "no TLS connection was accepted: connection reset",
		"something else": "no TLS connection was accepted",
	} {
		server := &netreport.Service{TLS: &tlsreport.Report{}}
		if problem != "" {
			server.TLS.Problems = []string{problem}
		}
		if got := refused(server); got != want {
			t.Errorf("%q: %q", problem, got)
		}
	}
}

// brokenWay stands for a connection whose answer stops the reader.
type brokenWay struct{ elsewhere }

func (*brokenWay) Dial(string, string, time.Duration) (net.Conn, error) { panic("broken") }

// probing is a collector that asks for these services and nothing else.
type probing struct{ targets []collecting.ProbeTarget }

func (p probing) Targets(processreport.Result) []collecting.ProbeTarget { return p.targets }

// TestOneServiceDoesNotEndTheCheck: a service whose answer stops the scan is
// said to be unchecked, those that were ruled out keep their reason, and the
// rest are still done. It cannot run beside other tests, as it changes the
// list of collectors.
func TestOneServiceDoesNotEndTheCheck(t *testing.T) {
	log.SetOutput(io.Discard) // the trace of the panic made here
	defer log.SetOutput(os.Stderr)
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	good, broken, left := *tcpService(server.Listener.Addr().String()), *tcpService("127.0.0.1:9"), *tcpService("127.0.0.1:10")
	broken.Via = &brokenWay{}
	left.NotChecked = "left alone"
	before := readers
	defer func() { readers = before }()
	readers = collecting.Set{Parts: []collecting.Reader{{Name: "probing", Collector: probing{targets: []collecting.ProbeTarget{broken, left, good}}}}}

	report := &machinereport.Report{}
	probeServices(report, t.TempDir(), &processreport.Result{})
	services := report.ServiceCheck.Services
	if len(services) != 3 || !strings.HasPrefix(services[0].NotChecked, "an internal error") || services[1].NotChecked != "left alone" || services[2].TLS == nil {
		t.Errorf("services: %+v", services)
	}
	if len(report.Problems) != 1 || !strings.HasPrefix(report.Problems[0], "checking the service on 127.0.0.1:9: ") {
		t.Errorf("problems: %q", report.Problems)
	}

	// Without the running programs nothing can be checked, and that is said. On
	// macOS, where they are never read, collectRunning says it instead.
	problems := 1
	if runtime.GOOS == "darwin" {
		problems = 0
	}
	report = &machinereport.Report{}
	probeServices(report, t.TempDir(), nil)
	if report.ServiceCheck != nil || len(report.Problems) != problems {
		t.Errorf("no programs: %+v, %q", report.ServiceCheck, report.Problems)
	}
}

// TestUnknownGreeting: a greeting that names no protocol is said to be that, without the
// advice about an option that only "scan" has.
func TestUnknownGreeting(t *testing.T) {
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
			conn.Write([]byte("\x05\x00\x00\x00\v\b\x05\x1a\x00")) // MySQL's X Protocol
			io.CopyN(io.Discard, conn, 8)
			conn.Close()
		}
	}()
	service := tcpService(listener.Addr().String())
	if probeService(service, "test-machine") || service.TLS != nil || service.NotChecked != servicereport.UnknownProtocol {
		t.Errorf("%+v", service)
	}
}
