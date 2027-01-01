package tlsscan

// These tests check what is worked out about a certificate chain: the
// root found in the trust store, and the key that signed each certificate.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/util/connect"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// newTestKey makes an ECDSA key on the given curve.
func newTestKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// issue makes a certificate for name with key, signed by the issuer (or
// by itself if issuer is nil).
func issue(t *testing.T, name string, key crypto.Signer, isCA bool, issuer *x509.Certificate, issuerKey crypto.Signer) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		template.KeyUsage = x509.KeyUsageCertSign
	} else {
		template.DNSNames = []string{name}
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if issuer == nil {
		issuer, issuerKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// TestChainRootAndIssuerKeys: a server sends its certificate (P-256 key)
// and an intermediate (P-256 key), but not the root (P-384 key), which is
// in the trust store. The report should add the root, marked as coming
// from the trust store, and give each certificate the key that signed it.
func TestChainRootAndIssuerKeys(t *testing.T) {
	rootKey, intermediateKey, leafKey := newTestKey(t, elliptic.P384()), newTestKey(t, elliptic.P256()), newTestKey(t, elliptic.P256())
	root := issue(t, "Test Root", rootKey, true, nil, nil)
	intermediate := issue(t, "Test Intermediate", intermediateKey, true, root, rootKey)
	leaf := issue(t, "www.test", leafKey, false, intermediate, intermediateKey)

	trustStore = x509.NewCertPool()
	trustStore.AddCert(root)
	defer func() { trustStore = nil }()

	collection := newCertificateCollection()
	collection.add([]*x509.Certificate{leaf, intermediate}, "test")

	// The host name does not match: the certificate is not trusted, but
	// the root is still found.
	for _, hostName := range []string{"www.test", "other.test"} {
		reports := collection.reports(hostName, "")
		if len(reports) != 1 {
			t.Fatalf("got %d reports", len(reports))
		}
		report := reports[0]
		if report.TrustedBySystem != (hostName == "www.test") {
			t.Errorf("%s: trusted = %v (%s)", hostName, report.TrustedBySystem, report.VerificationError)
		}
		if report.IssuerKey == nil || report.IssuerKey.Curve != "P-256" {
			t.Errorf("%s: server certificate's issuer key = %+v, want P-256", hostName, report.IssuerKey)
		}
		if len(report.Chain) != 2 {
			t.Fatalf("%s: chain = %+v, want the intermediate and the root", hostName, report.Chain)
		}
		sent, added := report.Chain[0], report.Chain[1]
		if sent.FromTrustStore || sent.IssuerKey == nil || sent.IssuerKey.Curve != "P-384" {
			t.Errorf("%s: intermediate = %+v, want sent by the server, signed by a P-384 key", hostName, sent)
		}
		if !added.FromTrustStore || added.Subject != "CN=Test Root" || added.PublicKey.Curve != "P-384" || added.IssuerKey != nil {
			t.Errorf("%s: root = %+v, want from the trust store, P-384, no issuer key (self-signed)", hostName, added)
		}

		// Each certificate names its issuer by fingerprint, found by its
		// signature, and carries its key identifiers.
		if report.IssuerFingerprint != sent.SHA256Fingerprint || report.IssuerMatch != tlsreport.IssuerMatchSignature ||
			sent.IssuerFingerprint != added.SHA256Fingerprint || sent.IssuerMatch != tlsreport.IssuerMatchSignature ||
			added.IssuerFingerprint != "" || added.IssuerMatch != "" {
			t.Errorf("%s: issuers: leaf %s (%s), intermediate %s (%s), root %q", hostName,
				report.IssuerFingerprint, report.IssuerMatch, sent.IssuerFingerprint, sent.IssuerMatch, added.IssuerFingerprint)
		}
		if report.AuthorityKeyID == "" || report.AuthorityKeyID != sent.SubjectKeyID || sent.AuthorityKeyID != added.SubjectKeyID {
			t.Errorf("%s: key identifiers: leaf AKI %s, intermediate SKI %s AKI %s, root SKI %s", hostName,
				report.AuthorityKeyID, sent.SubjectKeyID, sent.AuthorityKeyID, added.SubjectKeyID)
		}
	}
}

// TestChainRootNotTrusted: with a root that is not in the trust store,
// nothing is added and the server certificate's issuer is still known
// from the intermediate.
func TestChainRootNotTrusted(t *testing.T) {
	rootKey, intermediateKey, leafKey := newTestKey(t, elliptic.P384()), newTestKey(t, elliptic.P256()), newTestKey(t, elliptic.P256())
	root := issue(t, "Test Root", rootKey, true, nil, nil)
	intermediate := issue(t, "Test Intermediate", intermediateKey, true, root, rootKey)
	leaf := issue(t, "www.test", leafKey, false, intermediate, intermediateKey)

	trustStore = x509.NewCertPool() // empty
	defer func() { trustStore = nil }()

	collection := newCertificateCollection()
	collection.add([]*x509.Certificate{leaf, intermediate}, "test")
	report := collection.reports("www.test", "")[0]
	if report.TrustedBySystem || len(report.Chain) != 1 {
		t.Errorf("trusted = %v, chain = %+v; want untrusted, intermediate only", report.TrustedBySystem, report.Chain)
	}
	if report.IssuerKey == nil || report.IssuerKey.Curve != "P-256" {
		t.Errorf("issuer key = %+v, want P-256", report.IssuerKey)
	}
	if report.Chain[0].IssuerKey != nil {
		t.Errorf("intermediate's issuer key = %+v, want unknown (root not found)", report.Chain[0].IssuerKey)
	}
}

// Checking a signature with a key of this length takes seconds, and a server chooses both the
// key and how many certificates have it.
func TestEnormousKeysAreNotUsed(t *testing.T) {
	root, leaf := newTestKey(t, elliptic.P256()), newTestKey(t, elliptic.P256())
	issuer := issue(t, "issuer", root, true, nil, nil)
	certificate := issue(t, "www.example.com", leaf, false, issuer, root)
	if found := findIssuer(certificate, []*x509.Certificate{issuer}); found.match != tlsreport.IssuerMatchSignature {
		t.Fatalf("got %+v", found)
	}
	enormous := *issuer
	enormous.Raw = []byte("another")
	enormous.PublicKeyAlgorithm = x509.RSA
	enormous.PublicKey = &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), certinfo.MaxRSABits), E: 65537}
	if certinfo.CanCheck(&enormous) || !certinfo.CanCheck(issuer) {
		t.Error("the wrong keys are refused")
	}
	if _, err := verifyChain([]*x509.Certificate{certificate, &enormous}, ""); err == nil || !strings.Contains(err.Error(), "16384 bits") {
		t.Errorf("got %v", err)
	}
}

func TestLongChains(t *testing.T) {
	raw := issue(t, "www.example.com", newTestKey(t, elliptic.P256()), false, nil, nil).Raw
	c := newCertificateCollection()
	if err := c.addRaw(slices.Repeat([][]byte{raw}, 10*maxChain), "TLS 1.3"); err != nil || len(c.chains[c.order[0]]) != maxChain {
		t.Errorf("%d certificates, %v", len(c.chains[c.order[0]]), err)
	}
}

// A scan that has no time left says so, and makes no more connections.
func TestOutOfTime(t *testing.T) {
	dials := 0
	s := &Scanner{Address: "127.0.0.1:1", Host: "127.0.0.1", Timeout: time.Second, Dial: func() (net.Conn, error) {
		dials++
		return connect.Dial(connect.Within(nil, 0), "tcp", "127.0.0.1:1", time.Second)
	}}
	report := s.Scan()
	if dials != 1 || len(report.Incomplete) == 0 || len(report.Problems) != 1 || !coverage.SaysStoppedEarly(report.Problems[0]) {
		t.Errorf("%d tries, %q, %q", dials, report.Incomplete, report.Problems)
	}
}
