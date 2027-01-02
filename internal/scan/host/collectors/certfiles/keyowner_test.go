package certfiles

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
)

// made is a throwaway key with its certificate, as PEM.
type made struct {
	certificate         *x509.Certificate
	key                 crypto.Signer
	certPEM, keyPEM     string
	encryptedPrivateKey string
}

// issue makes a certificate for key, signed by issuer, or by itself if that is nil.
func issue(t *testing.T, name string, key crypto.Signer, issuer *made) made {
	t.Helper()
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: issuer == nil}
	parent, signer := template, key
	if issuer != nil {
		parent, signer = issuer.certificate, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	text := func(label string, data []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: data}))
	}
	return made{certificate, key, text("CERTIFICATE", der), text("PRIVATE KEY", private),
		"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFNTBfBgkqhkiG9w0B\n-----END ENCRYPTED PRIVATE KEY-----\n"}
}

// TestKeyOwner: the private key is put down to one certificate of a file, and to none if it could
// be that of several.
func TestKeyOwner(t *testing.T) {
	newRSA := func(bits int) crypto.Signer {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	curve, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := issue(t, "root", newRSA(2048), nil)
	server := issue(t, "server", newRSA(2048), &root)
	other := issue(t, "other", newRSA(2048), &root)
	small := issue(t, "small", curve, &root)
	ed := issue(t, "ed", edwards, nil)
	curve2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherCurve := issue(t, "other curve", curve2, &root)
	// A certificate that Go refuses: the version that it gives does not exist.
	broken := bytes.Replace(server.certificate.Raw, []byte{0xa0, 3, 2, 1, 2}, []byte{0xa0, 3, 2, 1, 9}, 1)
	damaged := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: broken}))

	for name, test := range map[string]struct {
		files map[string]string // in /srv
		want  string            // certificate, and where its key is
	}{
		"one file":                 {map[string]string{"a.pem": server.certPEM + server.keyPEM}, "server /srv/a.pem"},
		"a chain, key first":       {map[string]string{"a.pem": server.keyPEM + server.certPEM + root.certPEM}, "server /srv/a.pem"},
		"a chain, authority first": {map[string]string{"a.pem": root.certPEM + server.certPEM + server.keyPEM}, "server /srv/a.pem"},
		"a key beside a chain":     {map[string]string{"a.crt": server.certPEM + root.certPEM, "a.key": server.keyPEM}, "server /srv/a.key"},
		"its kind hidden":          {map[string]string{"a.crt": server.certPEM + root.certPEM, "a.key": server.encryptedPrivateKey}, "server /srv/a.key"},
		"two servers":              {map[string]string{"a.pem": server.certPEM + other.certPEM + other.keyPEM}, "other /srv/a.pem"},
		"two servers, no number":   {map[string]string{"a.crt": server.certPEM + other.certPEM, "a.key": server.encryptedPrivateKey}, ""},
		"another RSA key":          {map[string]string{"a.crt": server.certPEM, "a.key": other.keyPEM}, ""},
		"an authority with others": {map[string]string{"a.crt": server.certPEM + root.certPEM, "a.key": root.keyPEM}, "root /srv/a.key"},
		"unlike names":             {map[string]string{"a.crt": server.certPEM + root.certPEM, "secret.pem": server.keyPEM}, "server /srv/secret.pem"},
		"unlike names, two copies": {map[string]string{"a.crt": server.certPEM, "b.crt": server.certPEM, "my.key": server.keyPEM}, "server /srv/my.key, server /srv/my.key"},
		"nobody's key":             {map[string]string{"a.crt": server.certPEM, "my.key": other.keyPEM}, ""},
		"two kinds":                {map[string]string{"a.pem": server.certPEM + small.certPEM + small.keyPEM}, "small /srv/a.pem"},
		"the certificate twice":    {map[string]string{"a.pem": server.certPEM + server.certPEM + server.keyPEM}, "server /srv/a.pem"},
		"two keys":                 {map[string]string{"a.pem": server.certPEM + server.keyPEM + other.keyPEM}, ""},
		"another kind of key":      {map[string]string{"a.crt": server.certPEM, "a.key": small.keyPEM}, ""},
		"an authority's own":       {map[string]string{"a.crt": root.certPEM, "a.key": root.keyPEM}, "root /srv/a.key"},
		"Ed25519":                  {map[string]string{"a.crt": ed.certPEM, "a.key": ed.keyPEM}, "ed /srv/a.key"},
		"named like a key":         {map[string]string{"a.crt": server.certPEM, "a.key": "licence 1234\n"}, ""},
		"an empty key file":        {map[string]string{"a.crt": server.certPEM, "a.key": ""}, ""},
		"one cannot be read":       {map[string]string{"a.crt": damaged + root.certPEM, "a.key": server.encryptedPrivateKey}, ""},
		"one cannot be read, RSA":  {map[string]string{"a.crt": damaged + root.certPEM, "a.key": root.keyPEM}, "root /srv/a.key"},
		"its own cannot be read":   {map[string]string{"a.pem": damaged + root.certPEM + server.keyPEM}, ""},
		"nor of the same curve":    {map[string]string{"a.pem": damaged + small.certPEM + otherCurve.keyPEM}, ""},
		"no key":                   {map[string]string{"a.crt": server.certPEM}, ""},
	} {
		folder := t.TempDir()
		report, work := &machinereport.Report{}, collecting.NewWorkspace()
		for file, text := range test.files {
			if err := os.MkdirAll(filepath.Join(folder, "srv"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(folder, "srv", file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			work.Note(FileTopic, "/srv/"+file)
		}
		Collector{}.Collect(report, folder, work)
		got := []string{}
		for _, c := range report.CertificateFiles {
			if c.KeyLocation != "" {
				got = append(got, strings.TrimPrefix(c.Subject, "CN=")+" "+c.KeyProvider)
			}
		}
		// A key file is listed on its own if it is nobody's, and only then.
		if alone := name == "nobody's key"; len(report.KeyFiles) > 0 != alone {
			t.Errorf("%s: key files %+v", name, report.KeyFiles)
		}
		if len(report.CertificateFiles) == 0 || strings.Join(got, ", ") != test.want {
			t.Errorf("%s: got %q of %d certificates, want %q", name, got, len(report.CertificateFiles), test.want)
		}
	}
}
