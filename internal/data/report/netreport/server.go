package netreport

import (
	"strings"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/citrixreport"
	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/httpreport"
	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/oraclereport"
	"github.com/hordwise/hordwise/internal/data/report/pptpreport"
	"github.com/hordwise/hordwise/internal/data/report/rdpreport"
	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/data/report/spicereport"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/vncreport"
)

// HTTP3Service is the ProtocolName of a QUICScan: what a web server advertises over
// QUIC is always HTTP/3. A port scanned as QUIC on its own may be anything.
const HTTP3Service = "HTTP/3 (QUIC)"

// Service is the complete result of scanning one server. Normally exactly
// one of TLS, SSH, IKE, Oracle, PPTP and SMB is filled in, depending on
// Protocol. StartTLS
// names the plain-text protocol used before TLS, if any. Service is a
// human-readable name for what was scanned, such as "LDAPS (TLS)" or
// "SMTP (STARTTLS)".
//
// SQL Server is the exception: it has two ways to start TLS, and both are
// scanned (see scanSQLServer). TLS holds the result of the usual way
// (TDS 7.x, where TLS travels inside SQL Server's own packets) and
// MSSQLStrict the result of "strict" encryption (TDS 8.0, where TLS starts
// at the first byte, as with HTTPS). A way the server refused is left
// out (nil), and the other report has a note saying so.
//
// Remote Desktop is another. RDP holds what the server accepts of the encryption it had before TLS,
// and is nil if it refuses that. TLS is then nil if the server has no TLS.
//
// For plain TLS servers, HTTPS is the result of one ordinary web request
// (see redirect.go): whether the server is a web server, and whether it
// sends visitors to another server. RedirectScan is the full report on
// that other server, if it was scanned (Options.FollowRedirects). The
// request is made only on common web ports unless Options.RedirectCheck
// says otherwise; HTTPSNote says when it was left out for that reason.
// QUICScan is the full report on the QUIC (HTTP/3) service the server
// advertised in that answer, if it was scanned (see http3.go).
type Service struct {
	Target              Target                 `json:"target"`
	Protocol            string                 `json:"protocol"`
	StartTLS            string                 `json:"starttls,omitempty"`
	ProtocolName        string                 `json:"protocol_name"`
	ProtocolDetection   string                 `json:"protocol_detection"`
	ScanStarted         time.Time              `json:"scan_started"`
	ScanDurationSeconds float64                `json:"scan_duration_seconds"`
	TLS                 *tlsreport.Report      `json:"tls"`
	VNC                 *vncreport.Report      `json:"vnc"`
	MSSQLStrict         *tlsreport.Report      `json:"mssql_strict"`
	SSH                 *sshreport.Report      `json:"ssh"`
	IKE                 *ikereport.Report      `json:"ike"`
	Oracle              *oraclereport.Report   `json:"oracle"`
	PPTP                *pptpreport.Report     `json:"pptp"`
	SMB                 *smbreport.Report      `json:"smb"`
	RDP                 *rdpreport.Report      `json:"rdp"`
	SPICE               *spicereport.Report    `json:"spice"`
	RustDesk            *rustdeskreport.Report `json:"rustdesk"`
	Citrix              *citrixreport.Report   `json:"citrix"`
	HTTPS               *httpreport.Report     `json:"https_check"`
	HTTPSNote           string                 `json:"https_check_note,omitempty"`
	RedirectScan        *Service               `json:"redirect_scan"`
	QUICScan            *Service               `json:"quic_scan"`

	// Verdicts is what the policy says about this report. A redirect or QUIC
	// scan has its own. It is no part of the report's facts, so the JSON has
	// it elsewhere (package jsonreport).
	Verdicts *judgement.Verdicts `json:"-"`

	// Trust says which algorithms count as post-quantum for the readiness
	// answer and the summary, with what the policy file does not trust taken
	// away. Package judge sets it. It is no fact either.
	Trust judgement.Trust `json:"-"`

	// Coverage says how much the scan covered.
	Coverage *coverage.Server `json:"coverage"`
}

// Target says what was scanned.
type Target struct {
	Host      string      `json:"host"`
	Port      scalar.Port `json:"port"`
	IPAddress string      `json:"ip_address"`
	// Transport is what the protocol was carried over, TransportTCP or
	// TransportUDP. Read it with Server.Transport.
	Transport string `json:"transport,omitempty"`

	// Name is the name the server was asked for, where that is not the
	// host: one address can hold many sites, each a server of its own. A
	// subject whose protocol asks for something by name (a database, say)
	// sets it; NoteName does for TLS.
	Name string `json:"name,omitempty"`
}

// The values of Target.Transport.
const (
	TransportTCP = "tcp"
	TransportUDP = "udp"
)

// NoteName sets the target's name from the server name sent in TLS, if it is
// not set already and is not just the host again. (The dot that may end a full
// DNS name is never sent.)
func (s *Service) NoteName() {
	host := strings.TrimSuffix(s.Target.Host, ".")
	for _, tls := range []*tlsreport.Report{s.TLS, s.MSSQLStrict} {
		if s.Target.Name == "" && tls != nil && !strings.EqualFold(tls.ServerNameSent, host) {
			s.Target.Name = tls.ServerNameSent
		}
	}
}

// Transport says whether the server was scanned over TCP or UDP: as
// recorded, or if it was not, as the protocol tells.
func (s *Service) Transport() string {
	switch {
	case s.Target.Transport != "":
		return s.Target.Transport
	case s.Protocol == ProtocolQUIC, s.Protocol == ProtocolDTLS, s.Protocol == ProtocolIKE:
		return TransportUDP
	}
	return TransportTCP
}

// Values of Service.Protocol that the reports treat specially. The scanner
// package names every protocol (scanner.ProtocolQUIC is this one).
const (
	ProtocolTLS  = "tls"  // a TLS server (also STARTTLS, and TLS inside OpenVPN)
	ProtocolQUIC = "quic" // TLS 1.3 inside QUIC, the transport of HTTP/3
	ProtocolDTLS = "dtls" // TLS over UDP
	ProtocolVNC  = "vnc"  // remote desktop, with TLS inside it
	ProtocolSSH  = "ssh"
	ProtocolIKE  = "ike" // the key exchange of IPsec VPNs, over UDP
)

// StartTLSMSSQL is Service.StartTLS for Microsoft SQL Server, whose TLS is
// wrapped in its own messages (the starttls package's MSSQL).
const StartTLSMSSQL = "mssql"

// OpenVPNName starts the ProtocolName of an OpenVPN server ("OpenVPN over UDP ..."), whose
// Protocol is TLS, as that is what is inside.
const OpenVPNName = "OpenVPN"

// IsOpenVPN says whether the report is of an OpenVPN server.
func (s *Service) IsOpenVPN() bool { return strings.HasPrefix(s.ProtocolName, OpenVPNName) }
