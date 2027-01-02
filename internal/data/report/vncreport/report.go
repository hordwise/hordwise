package vncreport

import "github.com/hordwise/hordwise/internal/data/report/scalar"

// Report is the result of scanning one VNC server. If it offers TLS, the TLS
// results are reported separately (see netreport.Service).
type Report struct {
	ProtocolVersion string `json:"protocol_version"`
	// Offered names the security types as the server listed them.
	Offered       string       `json:"offered"`
	SecurityTypes []TypeReport `json:"security_types"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// Incomplete says why this scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`
}

// AppleVersion is the protocol version that macOS Screen Sharing gives. It is no version of RFB's.
const AppleVersion = "3.889"

// AppleSessionNote says what is known of a session with a Mac, which depends on the viewer.
const AppleSessionNote = "After the login, macOS encrypts the screen, keyboard and mouse only if the viewer asks for it, with AES-128. A scan cannot tell whether viewers ask."

// TypeReport describes one security type, or one VeNCrypt subtype.
type TypeReport struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Subtype bool   `json:"vencrypt_subtype"`
	// KeyBits is the size of the server's RSA key, or of Apple's
	// Diffie-Hellman group. The scanner adds that size to Primitives.
	KeyBits    scalar.Bits `json:"key_bits"`
	Primitives []string    `json:"primitives"`
}

// HasKey says whether the server sends a key for this type, or a Diffie-Hellman group,
// which has a size (KeyBits, 0 if the scan could not read it).
func (t TypeReport) HasKey() bool {
	if t.Subtype {
		return false
	}
	switch t.ID {
	case int(TypeRSAAES), int(TypeRSAAESne), int(TypeRSAAES256), int(TypeRSAAES256ne), int(TypeApple), int(TypeAppleRSA):
		return true
	}
	return false
}
