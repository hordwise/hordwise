package scanner

// A TLS server's name in a report comes from its port: 443 is HTTPS, 993 is
// IMAPS. On a port that says nothing, a web server read plain "TLS" beside its
// twin on 443. Here the server is asked, in the handshake alone: it is offered
// HTTP (ALPN), and picks it if it serves it. Nothing is sent after the
// handshake, so a service of another kind has no request to log or print (see
// redirect.go for why the web request is kept to common web ports).

import (
	"crypto/tls"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/tlsport"
	"github.com/hordwise/hordwise/internal/util/connect"
)

// webService is the name of a web server, as for port 443.
const webService = "HTTPS (TLS)"

// answeredHTTPS is added to how the protocol was found, once the web request was answered.
const answeredHTTPS = ". The server also answered an HTTPS request."

// nameWebServer names a TLS server as a web server if its port does not say
// what it is and it shows that it serves HTTP. A server too old for this
// handshake, or one that does not choose a protocol, stays "TLS".
func nameWebServer(report *netreport.Service, options Options, address string) {
	// The web request, where one was made, has answered already.
	answered := report.HTTPS != nil && report.HTTPS.Status != ""
	if answered && report.ProtocolName == webService {
		// It is known now, not assumed from the port.
		report.ProtocolDetection = strings.TrimSuffix(report.ProtocolDetection, assumedFrom(webService, options.Port)) + answeredHTTPS
		return
	}
	if tlsport.Lookup(options.Port).Service != "" || tlsport.Lookup(options.Port).NeverHTTP {
		return
	}
	if !answered && !picksHTTP(address, scannedName(options), options) {
		return
	}
	report.ProtocolName = webService
	if answered {
		report.ProtocolDetection += answeredHTTPS
		return
	}
	report.ProtocolDetection += "; named HTTPS because it serves HTTP"
}

// picksHTTP says whether the server chooses HTTP when a handshake offers it.
func picksHTTP(address, name string, options Options) bool {
	// The certificate is not checked: nothing is sent, and the only thing
	// read is which protocol the server chose.
	config := &tls.Config{ServerName: name, NextProtos: []string{"h2", "http/1.1"},
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	conn, err := connect.DialTLS(options.Via, address, options.Timeout, config)
	if err != nil {
		return false
	}
	defer conn.Close()
	return conn.ConnectionState().NegotiatedProtocol != ""
}
