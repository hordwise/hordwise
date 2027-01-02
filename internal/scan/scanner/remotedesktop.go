package scanner

// This file asks a Remote Desktop server about the encryption it had before TLS, which it may accept
// as well. The TLS scan never offers that, and would not notice.

import (
	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/scan/protocols/rdp"
	"github.com/hordwise/hordwise/internal/util/connect"
)

// refusesOwnNote is the note of a server that wants TLS, as most do.
const refusesOwnNote = "The server refuses Remote Desktop's own encryption, which is older than TLS and weaker."

// scanRemoteDesktop follows the TLS scan, whose report is there already. That report is taken away if
// the server has no TLS and has its own encryption, as it would say that anyone can read the traffic.
func scanRemoteDesktop(report *netreport.Service, options Options, address string) {
	own, err := (&rdp.Scanner{Address: address, Timeout: options.Timeout, Via: options.Via}).Scan()
	usesTLS := acceptedAnyVersion(report.TLS)
	switch {
	case err != nil && usesTLS:
		report.TLS.Incomplete = coverage.Add(report.TLS.Incomplete, coverage.NotTested)
		report.TLS.Problems = append(report.TLS.Problems, "Hordwise could not tell whether the server accepts Remote Desktop's own encryption too: "+connect.Explain(err))
	case err != nil: // the TLS report says what is wrong
	case own == nil && usesTLS:
		report.TLS.Notes = append(report.TLS.Notes, refusesOwnNote)
	case own == nil:
	default:
		report.RDP = own
		report.ProtocolName = "RDP (with TLS, and without it)"
		if report.TLS.OffersNoTLS() {
			report.TLS = nil
			report.ProtocolName = "RDP (without TLS)"
		}
	}
}
