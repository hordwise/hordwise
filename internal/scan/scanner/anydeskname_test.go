package scanner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/httpreport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// TestAnyDeskIsNamed by the certificate that it makes for itself, in a whole scan. Nobody names it.
func TestAnyDeskIsNamed(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "AnyDesk Client"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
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
			go func() {
				_ = conn.(*tls.Conn).Handshake()
				conn.Close()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	report, err := Scan(Options{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if report.ProtocolName != anyDeskService || !strings.HasSuffix(report.ProtocolDetection, "; named AnyDesk because of its certificate") {
		t.Errorf("%q, %q", report.ProtocolName, report.ProtocolDetection)
	}
}

// TestAnyDeskName: the certificate says more than the port, and an answered web request more than both.
func TestAnyDeskName(t *testing.T) {
	for _, c := range []struct {
		subject, port, web string
		named              bool
	}{
		{anyDeskCertificate, "7070", "", true},
		{anyDeskCertificate, "443", "", true},
		{anyDeskCertificate, "443", "200 OK", false},
		{"CN=web.example.test", "7070", "", false},
	} {
		report := &netreport.Service{Protocol: ProtocolTLS, HTTPS: &httpreport.Report{Status: c.web},
			TLS: &tlsreport.Report{Certificates: []tlsreport.CertificateReport{{Subject: c.subject, Issuer: c.subject}}}}
		nameService(report, c.port)
		if got := nameAnyDesk(report, c.port); got != c.named || (report.ProtocolName == anyDeskService) != c.named {
			t.Errorf("%+v: %v, %q", c, got, report.ProtocolName)
		}
		if c.named && strings.Contains(report.ProtocolDetection, "assumed") {
			t.Errorf("%+v: %q", c, report.ProtocolDetection)
		}
	}
	if nameAnyDesk(&netreport.Service{}, "7070") {
		t.Error("a service without TLS was named")
	}
}
