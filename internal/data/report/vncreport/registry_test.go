package vncreport

import (
	"slices"
	"strings"
	"testing"
)

// TestNumbersAsPublished has the security types by the numbers of the IANA
// registry, and VeNCrypt's subtypes by those of its own document. The number
// decides whether a server is said to encrypt, so a wrong one is a wrong
// answer.
func TestNumbersAsPublished(t *testing.T) {
	const open = "VNC-no-encryption"
	for number, want := range map[byte]struct {
		name  string
		plain bool // nothing after the login is encrypted
	}{
		1: {"None", true}, 2: {"VNC password", true}, 5: {"RSA-AES", false}, 6: {"RSA-AES, login only", true},
		16: {"Tight", true}, 18: {"TLS (anonymous)", false}, 19: {"VeNCrypt", false}, 30: {"Apple Diffie-Hellman", true},
		31: {"Apple Diffie-Hellman, asks to observe", true}, 32: {"Apple Diffie-Hellman, asks to control", true}, 33: {"Apple RSA", true},
		34: {"Apple shared key", true}, 35: {"Apple Kerberos", true}, 36: {"Apple SRP", true},
		129: {"RSA-AES-256", false}, 130: {"RSA-AES-256, login only", true},
	} {
		got := DescribeType(number)
		if got.Name != want.name || slices.Contains(got.Primitives, open) != want.plain {
			t.Errorf("type %d: %+v", number, got)
		}
	}
	// What is there to judge: the marks for what a type lacks are left out.
	for number, want := range map[byte]string{1: "", 2: "DES", 6: "RSA-key-transport SHA-1", 16: "", 19: "", 30: "DHE MD5 AES-128", 33: "RSA-key-transport", 35: "", 36: "DHE SHA-512", 113: "DHE DES"} {
		got := DescribeType(number)
		if strings.Join(got.Cryptography(), " ") != want || got.Plain() != (number == TypeNone) {
			t.Errorf("type %d: %q, plain %v", number, got.Cryptography(), got.Plain())
		}
	}
	if !DescribeSubtype(256).Plain() || DescribeSubtype(261).Plain() {
		t.Error("only VeNCrypt Plain has no cryptography")
	}
	for number, name := range map[uint32]string{256: "Plain", 257: "TLSNone", 258: "TLSVnc", 259: "TLSPlain", 260: "X509None", 261: "X509Vnc", 262: "X509Plain"} {
		got := DescribeSubtype(number)
		if got.Name != "VeNCrypt "+name || slices.Contains(got.Primitives, open) != (name == "Plain") {
			t.Errorf("subtype %d: %+v", number, got)
		}
		if strings.HasPrefix(name, "X509") != slices.Contains(CertificateSubtypes, number) || strings.HasPrefix(name, "TLS") != slices.Contains(AnonymousSubtypes, number) {
			t.Errorf("subtype %d is in the wrong list", number)
		}
	}
	if len(CertificateSubtypes) != 3 || len(AnonymousSubtypes) != 3 {
		t.Error("a subtype list has a number of another kind")
	}
}
