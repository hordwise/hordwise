package tlsscan

// SSL 3.0, the version before TLS 1.0. It is broken (the POODLE attack, 2014) and RFC 7568 prohibits it, but
// some products still accept it as they come: Citrix NetScaler 14.1 does (2027-01-02).
//
// Its ClientHello is that of TLS 1.0 without extensions, which SSL 3.0 does not have. That means that no
// host name is sent either, as with any client that is so old.
//
// One connection asks whether the server accepts it. What it accepts within SSL 3.0 is not listed: the
// version alone is enough to condemn. The question comes last in the scan, so that a server or firewall that blocks
// whoever asks it does not spoil the rest. Only a server that accepts no TLS is asked at once, as
// SSL 3.0 may then be all it has.

import (
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// renegotiationSignal is the cipher suite number that stands for the renegotiation_info extension, for
// hellos without extensions (RFC 5746, section 3.3). Some servers refuse clients that send neither.
const renegotiationSignal uint16 = 0x00FF

// The notes about old versions of SSL. A report on TLS has the first or the second.
const (
	ssl2And3Note = "Hordwise does not test SSL 2.0, and it did not test SSL 3.0 here. If the server accepts either, this report does not show it."
	ssl2Note     = "Hordwise does not test SSL 2.0. If the server accepts it, this report does not show it."
	// ssl3AcceptedNote says what the other sections leave out.
	ssl3AcceptedNote = "Hordwise does not list the cipher suites and key establishment methods that the server accepts in SSL 3.0."
	ssl3SilentNote   = "The server did not answer the SSL 3.0 offer. Silence may be how it refuses."
)

// canTestSSL30 says whether SSL 3.0 is worth asking about. DTLS has no such version, and neither has
// OpenVPN, the two that open connections in a way of their own (Dial).
func (s *Scanner) canTestSSL30() bool {
	return !s.Datagram && s.Dial == nil && s.blocked == nil && !s.plainText
}

// spokeTLS says whether the server answered a version check in some way that TLS has, if only by
// refusing it.
func (s *Scanner) spokeTLS() bool {
	return s.sawAlert || s.sawHangUp || s.answered
}

// scanSSL30 asks whether the server accepts SSL 3.0. The certificate that it sends is added to
// certificates, which matters only if no other version gave one.
func (s *Scanner) scanSSL30(certificates *certificateCollection) *tlsreport.VersionReport {
	name := tlsreport.VersionName(tlsreport.VersionSSL30)
	report := &tlsreport.VersionReport{Version: name, Primitives: tlsreport.VersionPrimitives(tlsreport.VersionSSL30)}
	response, err := s.probe(clientHelloOptions{Version: tlsreport.VersionSSL30, CipherSuites: append(s.legacySuiteIDs(), renegotiationSignal)})
	switch {
	case inconclusive(err):
		report.Unanswered = true
	case err == nil && response.Hello.Version == tlsreport.VersionSSL30:
		report.Supported = true
		if err := certificates.addRaw(response.Certificates, name+" handshake"); err != nil {
			s.addProblem("Hordwise could not read a certificate that the server sent: " + err.Error())
		}
	}
	return report
}

// reportSSL30 puts the answer first among the report's versions, which run from oldest to newest, with
// the notes that go with it. answer is nil if the server was not asked.
func reportSSL30(report *tlsreport.Report, answer *tlsreport.VersionReport) {
	if answer == nil {
		report.Notes = append(report.Notes, ssl2And3Note)
		return
	}
	report.ProtocolVersions = append([]tlsreport.VersionReport{*answer}, report.ProtocolVersions...)
	switch {
	case answer.Supported:
		report.Notes = append(report.Notes, ssl3AcceptedNote)
	case answer.Unanswered:
		report.Notes = append(report.Notes, ssl3SilentNote)
	}
	report.Notes = append(report.Notes, ssl2Note)
}
