// Package citrixreport is what the reports hold about Citrix, which shows a Windows desktop or program to
// another computer: a service, as a network scan finds it (Report), and the settings of a Windows machine
// that has Citrix's agent, the Virtual Delivery Agent or VDA (Settings).
//
// The protocol is called ICA. It can go inside TLS, and has three ways of its own to protect a session:
// Basic, SecureICA and Secure HDX. Nothing that a scan can see says which of the three is in use.
package citrixreport

import (
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
)

// The parts of a report that have verdicts.
const (
	PartVersion = "citrix_tls_version"
	PartSuite   = "citrix_cipher_suite"
)

// Report is what a service answered.
type Report struct {
	// ServerDetected is true if it greeted as Citrix does.
	ServerDetected bool `json:"server_detected"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// Incomplete says why this part of the scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`
}

// Settings is what Citrix's settings say about TLS on a Windows machine. All but TLS is empty if it is off.
type Settings struct {
	// TLS is true if Citrix accepts TLS.
	TLS bool `json:"tls"`
	// Port is where it does.
	Port scalar.Port `json:"port"`
	// OldestVersion is the oldest version that Citrix's settings allow, and SuiteSet the set of cipher suites
	// that they choose: GOV, COM or ALL.
	OldestVersion string `json:"oldest_version"`
	SuiteSet      string `json:"suite_set"`
	// Versions are those that Windows' settings allow as well, and that have a cipher suite. The oldest
	// comes first.
	Versions []settingreport.Algorithm `json:"versions"`
	// CipherSuites are those of the set that Windows' settings allow as well, in Citrix's order.
	CipherSuites []settingreport.Algorithm `json:"cipher_suites"`
}
