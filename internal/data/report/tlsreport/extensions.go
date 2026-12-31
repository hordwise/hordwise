package tlsreport

// This file names the TLS extensions that a client can send, and says what each one means.
//
// A report keeps an extension as one text, its name and its number, such as
// "server_name (0)". ExtensionText writes that text and ReadExtension reads it. They are
// kept together because each depends on the form that the other uses.

import (
	"fmt"
	"strconv"
	"strings"
)

// Extension is a TLS extension, for showing to a reader.
type Extension struct {
	Name    string // the registered name, such as "server_name", or "unknown"
	ID      string // its number, such as "0"
	Meaning string // what it says about the client
}

const (
	unknownExtension        = "unknown"
	unknownExtensionMeaning = "Hordwise does not know this extension."
)

// extensions are the extensions that a client is likely to send, by number. The names
// are those that IANA registered, apart from the drafts, which are marked.
var extensions = map[uint16]struct{ name, meaning string }{
	0:  {"server_name", "The name of the server that the client wants to reach."},
	1:  {"max_fragment_length", "The client asks the server to send its data in smaller pieces."},
	5:  {"status_request", "The client asks the server to include proof that its certificate has not been revoked (OCSP stapling)."},
	10: {"supported_groups", "The key establishment groups that the client offers."},
	11: {"ec_point_formats", "The ways of writing elliptic curve public keys that the client can read."},
	13: {"signature_algorithms", "The signature schemes that the client accepts."},
	15: {"heartbeat", "The client supports messages that check whether the other side is still there."},
	16: {"application_layer_protocol_negotiation", "The application protocols that the client offers, such as HTTP/2 (ALPN)."},
	17: {"status_request_v2", "An older way to ask for proof that the server's certificates have not been revoked. TLS 1.3 does not use it."},
	18: {"signed_certificate_timestamp", "The client asks for proof that the server's certificate is in a public log (Certificate Transparency)."},
	21: {"padding", "Empty data that makes the message longer. It has no other meaning."},
	22: {"encrypt_then_mac", "The client supports a safer way of protecting data with CBC cipher suites in TLS 1.2 and older."},
	23: {"extended_master_secret", "The client supports a safer way of making the connection's keys in TLS 1.2 and older."},
	27: {"compress_certificate", "The client accepts compressed certificates, which make the connection quicker to set up."},
	28: {"record_size_limit", "The largest piece of encrypted data that the client accepts."},
	34: {"delegated_credential", "The client accepts a short-lived key that the server's certificate has approved."},
	35: {"session_ticket", "The client can continue an earlier session by using a ticket from the server, in TLS 1.2 and older."},
	41: {"pre_shared_key", "The client offers to use a key that it already shares with the server, often from an earlier connection."},
	42: {"early_data", "The client wants to send data before the connection is fully set up (0-RTT)."},
	43: {"supported_versions", "The protocol versions that the client offers."},
	44: {"cookie", "The client returns a value that the server sent earlier in the same connection."},
	45: {"psk_key_exchange_modes", "The ways in which the client can use a key that it already shares with the server."},
	47: {"certificate_authorities", "The certificate authorities that the client trusts."},
	49: {"post_handshake_auth", "The client can send its own certificate after the connection has been set up."},
	50: {"signature_algorithms_cert", "The signature schemes that the client accepts in certificates."},
	51: {"key_share", "The public keys that the client sent in advance, for key establishment in TLS 1.3."},
	57: {"quic_transport_parameters", "The client's settings for the QUIC connection."},
	// Not registered with IANA. Chrome sends the first number in older versions and the
	// second in newer ones.
	0x4469: {"application_settings", "The client can exchange settings for the application protocol while the connection is set up."},
	0x44CD: {"application_settings", "The client can exchange settings for the application protocol while the connection is set up."},
	// A draft (draft-ietf-tls-trust-anchor-ids), which Chrome sends.
	0xCA34: {"trust_anchors", "The client says which certificate authorities it trusts, to help the server to choose a certificate."},
	0xFE0D: {"encrypted_client_hello", "The client either hides the real server name, or sends a dummy as browsers do."},
	0xFF01: {"renegotiation_info", "The client supports secure renegotiation, which protects TLS 1.2 and older from an attack on changing the settings of an open connection."},
}

// ExtensionText is how a report keeps the extension with this number: "server_name (0)",
// or "unknown (30583)" for one that is not in the list.
func ExtensionText(id uint16) string {
	name := unknownExtension
	if known, found := extensions[id]; found {
		name = known.name
	}
	return fmt.Sprintf("%s (%d)", name, id)
}

// ReadExtension reads the text that ExtensionText wrote, and adds what the extension
// means. Text in any other form is kept as the name.
func ReadExtension(text string) Extension {
	read := Extension{Name: text, Meaning: unknownExtensionMeaning}
	name, rest, found := strings.Cut(text, " (")
	number, closed := strings.CutSuffix(rest, ")")
	if !found || !closed {
		return read
	}
	id, err := strconv.ParseUint(number, 10, 16)
	if err != nil {
		return read
	}
	read.Name, read.ID = name, number
	if known, found := extensions[uint16(id)]; found {
		read.Meaning = known.meaning
	}
	return read
}
