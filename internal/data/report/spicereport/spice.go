// Package spicereport is what the reports hold about SPICE, the protocol with which QEMU shows the
// screen of a virtual machine, when a server speaks it without TLS.
//
// A SPICE server has a port for TLS and another without it. The one with TLS is reported as any other
// TLS service. A client opens a connection for each channel (the screen, the keyboard and so on), and
// the server can insist that some of them use the TLS port.
package spicereport

import (
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
)

// PartLogin is the part of a report that has verdicts.
const PartLogin = "spice_login"

// The names of the ways to log in.
const (
	// Password is a password that the client encrypts with a key that the server sends. A server
	// that asks for none is not told apart: it sends the key as well.
	Password = "Password, encrypted with RSA"
	// SASL leaves the login to another set of protocols, which the two sides agree later.
	SASL = "SASL"
)

// Report is what a server answered without TLS.
type Report struct {
	// ServerDetected is true if the server answered in SPICE.
	ServerDetected bool `json:"server_detected"`
	// Version is that of the protocol ("2.2"), or "" if it was not read.
	Version string `json:"version"`
	// Channels are those that the server answered for. It hangs up when asked for one that the
	// virtual machine does not have.
	Channels []Channel `json:"channels"`
	// Logins are the ways to log in without TLS. None are known if the server insists on TLS.
	Logins []settingreport.Algorithm `json:"logins"`
	// RSAKeyBits is the size of the key that encrypts the password, or 0 if there is none.
	RSAKeyBits scalar.Bits `json:"rsa_key_bits"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// Incomplete says why this part of the scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`
}

// Channel is one kind of connection that a client makes.
type Channel struct {
	Name string `json:"name"`
	// Unencrypted is true if the server accepts it without TLS, and false if it insists on TLS.
	Unencrypted bool `json:"unencrypted"`
}

// AcceptsUnencrypted says whether the server accepts any channel without TLS.
func (r *Report) AcceptsUnencrypted() bool {
	for _, channel := range r.Channels {
		if channel.Unencrypted {
			return true
		}
	}
	return false
}

// PasswordLogin is the login with a password, whose key has this size. Keys of 1024 bits are all that
// the protocol has room for.
func PasswordLogin(bits int) settingreport.Algorithm {
	primitives := []string{"RSA-key-transport"}
	switch {
	case bits == 0 || bits >= 2048:
	case bits >= 1024:
		primitives = append(primitives, "RSA-1024")
	default:
		primitives = append(primitives, "RSA-below-1024")
	}
	return settingreport.Algorithm{Name: Password, Primitives: primitives}
}

// UsualPort says whether QEMU is likely to have a screen on this port, SPICE or VNC.
//
// QEMU also listens for other things. One is for debuggers (gdb), and connecting to it stops the
// virtual machine, while another can lead to the machine's own console. They have no usual place in
// these ranges, and no other port of QEMU's is to be connected to without being asked.
func UsualPort(port int) bool {
	return port >= 5900 && port <= 5999 || // libvirt's first choices
		ProxmoxPort(port)
}

// ProxmoxPort says whether Proxmox may have given this port to a virtual machine's screen. It takes the
// first one that is free from 61000 on, and the end of the range here is ours.
func ProxmoxPort(port int) bool { return port >= 61000 && port <= 61999 }

// AllAlgorithmNames are the names that a policy can have rules for.
func AllAlgorithmNames() []string { return []string{Password, SASL} }

// AllPrimitives lists every building block that the report can name. A test checks that the
// built-in policy covers them.
func AllPrimitives() []string { return []string{"RSA-key-transport", "RSA-1024", "RSA-below-1024"} }
