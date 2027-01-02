package netreport

import (
	"slices"
	"strings"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// Client is the result of one client connection. Normally exactly one of
// TLS, SSH and IKE is filled in. If the client could not be read at all (for
// example it sent something that is neither TLS nor SSH), neither is, and
// Problems says why.
//
// For a STARTTLS client, Protocol is "tls", StartTLS names the plain-text
// protocol (such as "smtp"), and StartTLSTranscript shows what each side
// said before TLS started. A VNC client's Protocol is "vnc"; it has a transcript too, and a
// TLS part. A DTLS or OpenVPN client has a TLS part.
type Client struct {
	ListeningOn string        `json:"listening_on"`
	Client      ClientAddress `json:"client"`
	Protocol    string        `json:"protocol,omitempty"`

	// Introduced is how the client introduced itself, in its own words (an
	// SSH client's banner), where its protocol has it do so. It tells
	// apart two programs at one address. The protocol's subject sets it.
	Introduced string `json:"introduced,omitempty"`

	StartTLS           string                  `json:"starttls,omitempty"`
	ProtocolDetection  string                  `json:"protocol_detection"`
	ConnectedAt        time.Time               `json:"connected_at"`
	StartTLSTranscript []string                `json:"starttls_transcript"`
	TLS                *tlsreport.ClientReport `json:"tls"`
	SSH                *sshreport.ClientReport `json:"ssh"`
	IKE                *ikereport.ClientReport `json:"ike"`
	Problems           []string                `json:"problems"`

	// Verdicts is what the policy says about this report (see
	// Server.Verdicts).
	Verdicts *judgement.Verdicts `json:"-"`

	// Trust says which algorithms count as post-quantum (see Server.Trust).
	Trust judgement.Trust `json:"-"`

	// Coverage says how much the scan covered.
	Coverage *coverage.Client `json:"coverage"`
}

// BeforeTLS names the protocol in which the client started, before it changed to TLS
// ("SMTP"), for the heading of StartTLSTranscript.
func (c *Client) BeforeTLS() string {
	if c.StartTLS != "" {
		return ProtocolLabel(c.StartTLS)
	}
	return ProtocolLabel(c.Protocol)
}

// ProtocolLabel is a protocol's name as people write it: "SMTP", "OpenVPN".
func ProtocolLabel(name string) string {
	switch name {
	case "openvpn":
		return "OpenVPN"
	case "mssql":
		return "SQL Server"
	case "mysql":
		return "MySQL"
	case "postgres":
		return "PostgreSQL"
	case "managesieve":
		return "ManageSieve"
	case "oracle":
		return "Oracle"
	case "nomachine":
		return "NoMachine"
	case "citrix":
		return "Citrix"
	case "rustdesk":
		return "RustDesk"
	case "xmpp-server":
		return "XMPP server-to-server"
	}
	return strings.ToUpper(name)
}

// ToChooseProtocol ends the text of a report's protocol detection when the protocol is
// a guess.
const ToChooseProtocol = ". To choose another protocol, use `--protocol NAME`"

// IsGuess says whether a protocol detection is a guess.
func IsGuess(detection string) bool { return strings.Contains(detection, ToChooseProtocol) }

// ChosenProtocol is the protocol detection of a service or client whose protocol the
// user named, so nothing was detected.
func ChosenProtocol(protocol string) string {
	return ProtocolLabel(protocol) + ", chosen with `--protocol`"
}

// ConfirmedFromPort replaces GuessedFromPort once the server has answered in the protocol.
func ConfirmedFromPort(protocol string) string {
	return ProtocolLabel(protocol) + ", tried because of the port number and confirmed by the server's reply"
}

// GuessedFromPort is the protocol detection of a service or client whose port number is
// all there was to go by.
func GuessedFromPort(protocol string) string {
	return ProtocolLabel(protocol) + ", assumed from the port number" + ToChooseProtocol
}

// ClientAddress says where a connection came from.
type ClientAddress struct {
	IPAddress string      `json:"ip_address"`
	Port      scalar.Port `json:"port"`
}

// WebRequestWithoutTLS is the problem of a client that asked for a web page without TLS.
const WebRequestWithoutTLS = "the client sent a web request without TLS. If it should use HTTPS, check that its address starts with `https://`"

// WhyNoOffer says in a few words why nothing was read of what the client offers. The
// problems have the full account.
func (c *Client) WhyNoOffer() string {
	if len(c.Problems) == 0 {
		return ""
	}
	problem := c.Problems[0]
	has := func(texts ...string) bool {
		return slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(problem, text) })
	}
	switch {
	case has("the client left without sending anything", "the client sent nothing"):
		return "the client sent nothing"
	case problem == WebRequestWithoutTLS, has("without asking for TLS", "before it asked for TLS", "did not ask for TLS"):
		return "the client did not ask for TLS"
	case has("the client sent something that Hordwise does not recognise"):
		return "the client sent something that Hordwise does not recognise"
	}
	return "the client's offer could not be read"
}
