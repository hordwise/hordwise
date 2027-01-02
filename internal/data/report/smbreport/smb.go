// Package smbreport is what the reports hold about SMB, which is how Windows shares files: the
// versions and ciphers that a machine's settings allow (Side), and those that a server accepted
// (Report).
package smbreport

import "github.com/hordwise/hordwise/internal/data/report/settingreport"

// The versions, as the report names them. SMB 2.0.2 and 2.1 use the same cryptography, and so do
// 3.0 and 3.0.2.
const (
	Version1   = "SMB 1"
	Version2   = "SMB 2.0 and 2.1"
	Version30  = "SMB 3.0"
	Version311 = "SMB 3.1.1"
)

// Side is one side of file sharing. A Windows machine has two: it shares its own files, and uses
// those that other machines share. Each has its own settings.
type Side struct {
	// Server is true for the side that shares this machine's files.
	Server bool `json:"server"`
	// Versions are those allowed, the newest first, each with the algorithms that can sign its
	// messages.
	Versions []settingreport.Algorithm `json:"versions"`
	// Ciphers are those that can encrypt the connection, the preferred first. None if no version
	// that is allowed can encrypt.
	Ciphers []settingreport.Algorithm `json:"ciphers"`
	// EncryptionRequired is true if every connection must be encrypted. A server can also
	// require it for one share alone, which is not reported.
	EncryptionRequired bool `json:"encryption_required"`
}

// Report is the result of scanning one file server.
type Report struct {
	// ServerDetected is true if the server answered in SMB, even to refuse what was offered.
	ServerDetected bool `json:"server_detected"`

	// Versions are those the server accepted, the newest first, each with the algorithms that
	// can sign its messages.
	Versions []settingreport.Algorithm `json:"versions"`
	// Ciphers are those the server accepted for encryption; empty if it cannot encrypt.
	Ciphers []settingreport.Algorithm `json:"ciphers"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// Incomplete says why this scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`
}

// The parts of a report that have verdicts.
const (
	PartVersion = "smb_version"
	PartCipher  = "smb_cipher"
)

// The ciphers, as the report names them.
var (
	AES128GCM = settingreport.Algorithm{Name: "AES-128-GCM", Primitives: []string{"AES-128", "GCM"}}
	AES128CCM = settingreport.Algorithm{Name: "AES-128-CCM", Primitives: []string{"AES-128", "CCM"}}
	AES256GCM = settingreport.Algorithm{Name: "AES-256-GCM", Primitives: []string{"AES-256", "GCM"}}
	AES256CCM = settingreport.Algorithm{Name: "AES-256-CCM", Primitives: []string{"AES-256", "CCM"}}
)

// AllAlgorithmNames are the names that a policy can have rules for.
func AllAlgorithmNames() []string {
	return []string{Version1, Version2, Version30, Version311, AES128GCM.Name, AES128CCM.Name, AES256GCM.Name, AES256CCM.Name}
}

// AllPrimitives lists every building block that the report can name. A test checks that the
// built-in policy covers them.
func AllPrimitives() []string {
	return []string{"AES-128", "AES-256", "CCM", "GCM", "AES-GMAC", "AES-CMAC", "HMAC-SHA-256", "MD5"}
}
