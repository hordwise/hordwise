package rustdeskreport

import "github.com/hordwise/hordwise/internal/data/report/settingreport"

// Machine is the RustDesk of a machine: the program that shares its screen, a RustDesk server, or both.
type Machine struct {
	// Computers are the program's settings. Each user has their own, and so has its service.
	Computers []Settings `json:"computers"`
	// Session is what protects a session through a RustDesk server. It is fixed in the program, and
	// empty on a machine that has only the server.
	Session []settingreport.Algorithm `json:"session"`
	// Keys are the private keys of both. Nothing of them is kept but where they are.
	Keys []Key `json:"keys"`

	// ProgramUse and ServerUse say whether each was running during the scan (machinereport's UseRunning
	// or UseNotSeen). Empty if that is not known, or the machine does not have it.
	ProgramUse string `json:"program_use"`
	ServerUse  string `json:"server_use"`
}

// Settings are those of one user, or of the service.
type Settings struct {
	File string `json:"file"`
	// NotRead says why the file could not be read.
	NotRead string `json:"not_read"`
	// DirectAccess is true if other computers can connect straight to this one's address, and Port is
	// where (0 if they cannot).
	DirectAccess bool `json:"direct_access"`
	Port         int  `json:"port"`
}

// Key is a private key in a file.
type Key struct {
	File string `json:"file"`
	// Owner is KindComputer or KindServer.
	Owner string `json:"owner"`
	// Algorithm is "Ed25519", or "" if NotRead says why the key could not be read.
	Algorithm string `json:"algorithm"`
	NotRead   string `json:"not_read"`
}

// The parts of a machine's report that have verdicts.
const (
	PartSession = "rustdesk_session" // the item is the algorithm's name
	PartKey     = "rustdesk_key"     // the item is the key's file
)

// What a session uses, and KeyAlgorithm the kind of every key that RustDesk has.
const (
	KeyEstablishment = "X25519"
	Cipher           = "XSalsa20-Poly1305"
	KeyAlgorithm     = "Ed25519"
)

// SessionAlgorithms gives what protects a session through a server, from the program's source (version
// 1.5.5): the key establishment, then the cipher.
func SessionAlgorithms() []settingreport.Algorithm {
	return []settingreport.Algorithm{
		{Name: KeyEstablishment, Primitives: []string{KeyEstablishment}},
		{Name: Cipher, Primitives: []string{Cipher}},
	}
}

// AllPrimitives lists every building block that the report can name. A test checks that the
// built-in policy covers them.
func AllPrimitives() []string { return []string{KeyEstablishment, Cipher, KeyAlgorithm} }
