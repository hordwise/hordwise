package tlsreport

import "strconv"

// The parts of a TLS report the policy judges (see package judgement): one
// for each list, and for certificates one for each role, since a key is
// judged by the role its certificate plays. The item is the algorithm's
// name unless a function below gives it.
const (
	// A server's report and a client's.
	PartVersion     = "protocol_version"
	PartCipherSuite = "cipher_suite" // a server's: CipherSuiteItem

	// A server's report.
	PartTLS13Group           = "tls13_group"
	PartECDHECurve           = "tls12_ecdhe_curve"
	PartDHEGroup             = "tls12_dhe_group"         // DHEGroupItem
	PartRSAKeyTransport      = "tls12_rsa_key_transport" // RSAKeyTransportItem
	PartTLS13SignatureScheme = "tls13_signature_scheme"
	PartTLS12SignatureScheme = "tls12_signature_scheme"

	// A server's certificates, by role; the item is the certificate's
	// SHA-256 fingerprint. A root's signature is not judged.
	PartEndEntityKey          = "end_entity_key"
	PartEndEntitySignature    = "end_entity_signature"
	PartIntermediateKey       = "intermediate_ca_key"
	PartIntermediateSignature = "intermediate_ca_signature"
	PartRootKey               = "root_ca_key"

	// A client's report.
	PartGroup                      = "group"
	PartSignatureScheme            = "signature_scheme"
	PartCertificateSignatureScheme = "certificate_signature_scheme"
)

const (
	// RSAKeyTransportItem is key establishment with the certificate's own RSA key,
	// as judged: once for the server, beside the suites that use it.
	RSAKeyTransportItem = "RSA key transport"

	// RSAKeyTransport is its primitive.
	RSAKeyTransport = "RSA-key-transport"
)

// CipherSuiteItem is a server's cipher suite as judged: the same suite is
// listed under each version that offers it, so the version is part of it
// ("TLS 1.2: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").
func CipherSuiteItem(version, name string) string {
	return version + ": " + name
}

// DHEGroupItem is a finite-field group as judged: its size
// ("2048-bit prime"), the only thing known of it.
func DHEGroupItem(bits int) string {
	return strconv.Itoa(bits) + "-bit prime"
}

// IsRoot says whether a chain link is a root: it signs itself.
func (link ChainCertReport) IsRoot() bool {
	return link.Subject == link.Issuer
}

// KeyPart is the part a chain link's key is judged in: a root's or an
// intermediate's.
func (link ChainCertReport) KeyPart() string {
	if link.IsRoot() {
		return PartRootKey
	}
	return PartIntermediateKey
}
