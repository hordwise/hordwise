// Package rdpreport is what the reports hold about the encryption that Remote Desktop (RDP) has of
// its own, from before it used TLS: what a server accepted (Report), and what the settings of a
// Windows machine allow (Settings). Microsoft calls it "standard RDP security".
//
// The client makes up the secret that the session's keys come from, and sends it encrypted with the
// server's RSA key. What the server's TLS accepts is in an ordinary TLS report.
package rdpreport

import (
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
)

// The ways of encrypting a session. The RC4 ones protect each message with a mixture of SHA-1 and
// MD5. Only the weaker of the two is named, as it is what decides.
var (
	RC4With40   = settingreport.Algorithm{Name: "RC4 with 40-bit keys", Primitives: []string{"RC4", "MD5"}}
	RC4With56   = settingreport.Algorithm{Name: "RC4 with 56-bit keys", Primitives: []string{"RC4", "MD5"}}
	RC4With128  = settingreport.Algorithm{Name: "RC4 with 128-bit keys", Primitives: []string{"RC4", "MD5"}}
	TripleDES   = settingreport.Algorithm{Name: "Triple DES", Primitives: []string{"3DES", "HMAC-SHA-1"}}
	Unencrypted = settingreport.Algorithm{Name: "No encryption", Primitives: []string{}}
)

// KeyTransport is how the client sends the secret, as the report and a policy name it.
const KeyTransport = "RSA key transport"

// The parts of a report that have verdicts.
const (
	PartCipher       = "rdp_cipher"
	PartKeyTransport = "rdp_key_transport"
)

// Report is what a server accepted of Remote Desktop's own encryption. There is none for a server
// that refuses it, as that server is a TLS one like any other.
type Report struct {
	// Ciphers are those the server accepted, the strongest first.
	Ciphers []settingreport.Algorithm `json:"ciphers"`
	// RSAKeyBits is the size of the key that the client's secret is encrypted with, or 0 (null in JSON) if it
	// is not known.
	RSAKeyBits scalar.Bits `json:"rsa_key_bits"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// Incomplete says why this part of the scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`
}

// Encrypts says whether the server accepted anything that encrypts.
func Encrypts(ciphers []settingreport.Algorithm) bool {
	for _, cipher := range ciphers {
		if len(cipher.Primitives) > 0 {
			return true
		}
	}
	return false
}

// Settings is what a Windows machine's settings let a client use to connect to its Remote Desktop.
type Settings struct {
	Port scalar.Port `json:"port"`
	// TLS is true if a client can use TLS.
	TLS bool `json:"tls"`
	// LoginFirst is true if a client must log in before the session starts (Network Level
	// Authentication), which it does inside TLS.
	LoginFirst bool `json:"login_first"`
	// Ciphers are those of Remote Desktop's own encryption that a client can use instead of TLS,
	// the strongest first. None if it must use TLS.
	Ciphers []settingreport.Algorithm `json:"ciphers"`
}

// KeyPrimitives are the building blocks of KeyTransport with a key of this size. A size that is
// strong enough today is not named: the key's being RSA already decides.
func KeyPrimitives(bits int) []string {
	primitives := []string{"RSA-key-transport"}
	switch {
	case bits == 0 || bits >= 2048:
	case bits >= 1024:
		primitives = append(primitives, "RSA-1024")
	default:
		primitives = append(primitives, "RSA-below-1024")
	}
	return primitives
}

// AllAlgorithmNames are the names that a policy can have rules for.
func AllAlgorithmNames() []string {
	return []string{TripleDES.Name, RC4With128.Name, RC4With56.Name, RC4With40.Name, Unencrypted.Name, KeyTransport}
}

// AllPrimitives lists every building block that the report can name. A test checks that the
// built-in policy covers them.
func AllPrimitives() []string {
	return []string{"RSA-key-transport", "RSA-1024", "RSA-below-1024", "RC4", "MD5", "3DES", "HMAC-SHA-1"}
}
