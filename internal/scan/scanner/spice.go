package scanner

// This file recognises SPICE, the screen of a virtual machine, where nobody named it. It has no port
// of its own, and its servers say nothing until they are asked.
//
// One without TLS gives itself away on most ports: it answers the TLS that is tried there (see
// retryOnLateGreeting). Two cases are left, both on the ports where QEMU usually has its screens. One
// is a silent port that was taken for VNC's, and the other a TLS service that nothing tells from any
// other.

import (
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/spicereport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
	"github.com/hordwise/hordwise/internal/scan/protocols/spice"
)

// fromItsAnswer is how SPICE was recognised.
const fromItsAnswer = "SPICE, found automatically from the server's answer"

// recogniseSPICE follows a scan that went by a guess, and changes the report if the server is SPICE.
func recogniseSPICE(report *netreport.Service, options Options, address string) {
	if !detectsByGreeting(options) || !spicereport.UsualPort(int(scalar.ParsePort(options.Port))) {
		return
	}
	target := protocol.Target{Address: address, Port: options.Port, Host: options.Host, ServerName: options.ServerName, Timeout: options.Timeout, Via: options.Via}
	switch {
	case report.VNC != nil && report.VNC.ProtocolVersion == "" && report.ProtocolDetection == netreport.GuessedFromPort(netreport.ProtocolVNC):
		plain, usesTLS := (&spice.Scanner{Address: address, Timeout: options.Timeout, Via: options.Via}).Answers()
		if !plain && !usesTLS {
			return
		}
		report.VNC, report.Protocol, report.ProtocolName = nil, spice.Name, spice.Scanning{}.Service(options.Port)
		spice.Scanning{}.Scan(report, target)
		report.ProtocolDetection = fromItsAnswer
		if report.ProtocolName == "TLS" {
			report.ProtocolDetection = silentDetection
		}
	case report.Protocol == ProtocolTLS && report.StartTLS == "" && report.ProtocolDetection == silentDetection &&
		report.TLS != nil && acceptedAnyVersion(report.TLS) && (report.HTTPS == nil || report.HTTPS.Status == ""):
		if spice.NameTLS(report, target) {
			report.ProtocolDetection = fromItsAnswer
		}
	}
}
