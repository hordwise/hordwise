package keychain

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"os"
	"testing"
)

// sample is a keychain that macOS 26.7 made, with one throwaway certificate and no private key.
func sample(t testing.TB) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/certificate.keychain")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRead(t *testing.T) {
	contents, err := Read(bytes.NewReader(sample(t)))
	if err != nil || len(contents.Certificates) != 1 || contents.HasPrivateKey {
		t.Fatalf("got %d certificates, private key %v, %v", len(contents.Certificates), contents.HasPrivateKey, err)
	}
	if c, err := x509.ParseCertificate(contents.Certificates[0]); err != nil || c.Subject.CommonName != "Example recovery" {
		t.Errorf("got %v, %v", c, err)
	}
}

// TestPrivateKey: a private key is noticed by its table's count, which is all that is read of it.
func TestPrivateKey(t *testing.T) {
	data := sample(t)
	// The table of private keys starts with its size and type. The count comes next.
	at := bytes.Index(data, []byte{0, 0, 1, 0x78, 0, 0, 0, privateKeys})
	if at < 0 {
		t.Fatal("no table of private keys")
	}
	binary.BigEndian.PutUint32(data[at+8:], 1)
	if contents, err := Read(bytes.NewReader(data)); err != nil || !contents.HasPrivateKey {
		t.Errorf("got %v, %v", contents.HasPrivateKey, err)
	}
}

func TestNotAKeychain(t *testing.T) {
	for _, data := range []string{"", "kyc", "SQLite format 3"} {
		if _, err := Read(bytes.NewReader([]byte(data))); !errors.Is(err, ErrNotKeychain) {
			t.Errorf("%q: %v", data, err)
		}
	}
	if _, err := Read(bytes.NewReader(sample(t)[:5000])); err == nil {
		t.Error("half a keychain, and no error")
	}
}

// FuzzRead: a damaged file gives an error or what is in it, and never a crash.
func FuzzRead(f *testing.F) {
	f.Add(sample(f))
	f.Fuzz(func(t *testing.T, data []byte) {
		contents, _ := Read(bytes.NewReader(data))
		for _, der := range contents.Certificates {
			if len(der) > len(data) {
				t.Errorf("a certificate of %d bytes from %d", len(der), len(data))
			}
		}
	})
}
