package quic

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
)

// TestServiceNamed: the service is what answered, and a port where nothing
// did keeps its general name and is said to be silent.
func TestServiceNamed(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	good := startServer(t, []tls.CurveID{tls.CurveP256})
	dns := startServerWith(t, []tls.CurveID{tls.CurveP256}, func(c *tls.Config) { c.NextProtos = []string{"doq"} })
	both := inFrontOf(t, func(n int) string {
		if n == 2 { // asked for DNS over QUIC
			return dns
		}
		return good
	})
	for _, c := range []struct {
		address, service string
		noAnswer         bool
	}{
		{good, "QUIC (HTTP/3)", false},
		{both, "QUIC (HTTP/3) and DNS over QUIC", false},
		{silent.LocalAddr().String(), "QUIC", true},
	} {
		report := &netreport.Service{ProtocolName: "QUIC"}
		noAnswer, err := Carrier{}.Scan(report, protocol.Target{Address: c.address, Host: "127.0.0.1", Timeout: 300 * time.Millisecond})
		if err != nil || noAnswer != c.noAnswer || report.ProtocolName != c.service || report.TLS == nil {
			t.Errorf("%s: %q, no answer %v, error %v", c.service, report.ProtocolName, noAnswer, err)
		}
	}
}

// TestPostQuantumCertificate: the scan offers to accept one, and the report has it.
func TestPostQuantumCertificate(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	address := startServerWith(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, func(c *tls.Config) {
		// Beside the classical one that it has: the server takes the first that the client accepts.
		c.Certificates = append([]tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, c.Certificates...)
	})
	report := &netreport.Service{ProtocolName: "QUIC"}
	if _, err := (Carrier{}).Scan(report, protocol.Target{Address: address, Host: "127.0.0.1", Timeout: 2 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if len(report.TLS.Certificates) == 0 || report.TLS.Certificates[0].PublicKey.Algorithm != "ML-DSA-65" {
		t.Errorf("certificates %+v, problems %q", report.TLS.Certificates, report.TLS.Problems)
	}
}
