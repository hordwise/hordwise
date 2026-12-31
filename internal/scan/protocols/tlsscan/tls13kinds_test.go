package tlsscan

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// certificatesOfKinds makes a certificate with an RSA, an ECDSA P-256, an ECDSA P-384
// and an Ed25519 key, in that order.
func certificatesOfKinds(t *testing.T) []tls.Certificate {
	t.Helper()
	first, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	third, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, fourth, _ := ed25519.GenerateKey(rand.Reader)
	made := []tls.Certificate{}
	for i, key := range []crypto.Signer{first, second, third, fourth} {
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		made = append(made, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key})
	}
	return made
}

// kindsIn are the kinds of key in a report's certificates, sorted.
func kindsIn(report *tlsreport.Report) []string {
	kinds := []string{}
	for _, certificate := range report.Certificates {
		kinds = append(kinds, certificate.PublicKey.Algorithm+" "+certificate.PublicKey.Curve)
	}
	slices.Sort(kinds)
	return kinds
}

// TestEveryKindOfCertificate: a server with only TLS 1.3 shows each kind that it has.
func TestEveryKindOfCertificate(t *testing.T) {
	t.Parallel()
	address := startFlakyServer(t, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: certificatesOfKinds(t)}, 1<<30)
	report := (&Scanner{Address: address, Host: "localhost", Timeout: 2 * time.Second}).Scan()
	same(t, "kinds", kindsIn(report), "ECDSA P-256", "ECDSA P-384", "Ed25519 ", "RSA ")
	if len(report.Problems) != 0 || len(report.Incomplete) != 0 {
		t.Errorf("problems %q, incomplete %q", report.Problems, report.Incomplete)
	}
}

// TestCertificateThatCannotBeRead: one that the server has, but that cannot be read,
// is a problem. An alert in its place says that the server has none.
func TestCertificateThatCannotBeRead(t *testing.T) {
	t.Parallel()
	config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: certificatesOfKinds(t)[:2]}
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		// Only Hordwise's own handshake offers three suites and few schemes.
		if len(hello.CipherSuites) == 3 && len(hello.SignatureSchemes) < 4 {
			hello.Conn.Close()
		}
		return nil, nil
	}
	report := (&Scanner{Address: startFlakyServer(t, config, 1<<30), Host: "localhost", Timeout: 2 * time.Second}).Scan()
	if len(report.Certificates) != 1 || !hasProblem(report, "Hordwise could not read the server's ") || !slices.Contains(report.Incomplete, coverage.CertificateNotRead) {
		t.Errorf("%d certificates, problems %q, incomplete %q", len(report.Certificates), report.Problems, report.Incomplete)
	}
}

// TestKindsOfKey: a scheme and the certificate that it signs with have the same kind,
// and schemes that TLS 1.3 signs no handshake with have none.
func TestKindsOfKey(t *testing.T) {
	kinds := map[string]string{}
	for _, scheme := range tlsreport.SignatureSchemes {
		kinds[scheme.Name] = keyKindOf(scheme)
	}
	for name, want := range map[string]string{
		"mldsa65": "ML-DSA-65", "ed448": "Ed448", "ecdsa_secp521r1_sha512": "ECDSA P-521", "rsa_pss_rsae_sha384": "RSA",
		"rsa_pss_pss_sha256": rsaPSSOnly, "rsa_pkcs1_sha256": "", "ecdsa_sha1 (legacy)": "", "dsa_sha256 (legacy)": "",
	} {
		if got, known := kinds[name]; !known || got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	for i, scheme := range []string{"rsa_pss_rsae_sha256", "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ed25519"} {
		certificate, err := x509.ParseCertificate(certificatesOfKinds(t)[i].Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if got := keyKind(certificate); got != kinds[scheme] {
			t.Errorf("%s: the certificate is %q, the scheme %q", scheme, got, kinds[scheme])
		}
	}
}
