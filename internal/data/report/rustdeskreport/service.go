// Package rustdeskreport is what the reports hold about RustDesk, which shows and controls the screen of
// a computer over the network: this file for a service, and machine.go for a machine.
//
// Two computers usually find each other through a RustDesk server, and agree the encryption between
// themselves. A computer can also accept connections straight to its address (direct IP access), and
// those are not encrypted at all.
package rustdeskreport

// The kinds of service.
const (
	// KindComputer is a computer that accepts direct IP access.
	KindComputer = "computer"
	// KindServer is a RustDesk server, through which computers find each other.
	KindServer = "server"
)

// The ports of a RustDesk server that answer a question of ours. Its others do not say what they are.
const (
	PortNATTest = 21115
	PortMain    = 21116
)

// PortDirect is where a computer accepts direct IP access, unless its settings name another.
const PortDirect = 21118

// Report is what a service answered.
type Report struct {
	// ServerDetected is true if it answered as RustDesk does.
	ServerDetected bool `json:"server_detected"`
	// Kind is KindComputer or KindServer, or "" if nothing was detected.
	Kind string `json:"kind"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// Incomplete says why this part of the scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`
}
