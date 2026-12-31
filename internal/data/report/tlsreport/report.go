package tlsreport

import (
	"slices"
	"strings"
	"time"

	"github.com/hordwise/hordwise/internal/data/certinfo"
)

// This file defines the shape of the scan results. The structures here are
// turned straight into JSON: the `json:"..."` tags give each field its JSON
// name. To change the output format later, this is the file to start from.

// Report is the result of scanning one TLS server.
type Report struct {
	ServerNameSent   string                 `json:"server_name_sent,omitempty"`
	ProtocolVersions []VersionReport        `json:"protocol_versions"`
	KeyEstablishment KeyEstablishmentReport `json:"key_establishment"`
	SignatureSchemes SignatureReport        `json:"signature_schemes"`
	CipherSuites     []CipherSuiteListing   `json:"cipher_suites"`
	Certificates     []CertificateReport    `json:"certificates"`

	// SessionFeatures are the properties of the connection that are not
	// algorithms: extended master secret, secure renegotiation and so on
	// (see sessionfeatures.go). JSON and CBOM only; nil if not tested.
	SessionFeatures *SessionFeatures `json:"session_features"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// PlainTextStart is what the server sent when it answered with text
	// instead of TLS (a greeting such as "220 mail ESMTP"), from its first
	// bytes. It lets the caller see what the server really speaks. It is not
	// part of the report's output.
	PlainTextStart []byte `json:"-"`

	// AnsweredWithAlert is set when the server answered a hello with a TLS
	// alert: it speaks TLS, even if it refused everything. Not part of the
	// report's output.
	AnsweredWithAlert bool `json:"-"`

	// Incomplete says why this scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`
}

// VersionReport says whether one TLS version is supported.
type VersionReport struct {
	Version   string `json:"version"`
	Supported bool   `json:"supported"`
	// Unanswered says that the server did not answer the offer of this version,
	// although it answered others: it may accept the version all the same.
	Unanswered bool `json:"unanswered"`
	// Primitives are the building blocks this is made of, which the
	// security policy judges.
	Primitives []string `json:"primitives"`
}

// KeyEstablishmentReport lists how the server can agree a shared secret.
type KeyEstablishmentReport struct {
	// TLS13Groups are the groups accepted for TLS 1.3, including any
	// post-quantum ones.
	TLS13Groups []GroupReport `json:"tls13_groups"`

	// TLS13GroupsPreference says whose order TLS13Groups is in, with the
	// same values as CipherSuiteListing.Preference: "server" (the list is
	// the server's order of preference), "client" (the server follows the
	// client's order, and the list is in the scanner's usual order) or ""
	// (not known). It can also be "first" (see PreferenceUnknownFirst).
	TLS13GroupsPreference string `json:"tls13_groups_preference,omitempty"`

	// TLS12ECDHECurves are the curves accepted for ECDHE in TLS 1.2 or
	// older (tested with the newest of those the server supports).
	TLS12ECDHECurves []GroupReport `json:"tls12_ecdhe_curves"`

	// TLS12ECDHECurvesPreference is the same for LegacyECDHECurves.
	TLS12ECDHECurvesPreference string `json:"tls12_ecdhe_curves_preference,omitempty"`

	// TLS12DHEGroups are the finite-field DH groups (by prime size) the
	// server used for DHE suites in TLS 1.2 or older.
	TLS12DHEGroups []DHEGroupReport `json:"tls12_dhe_groups"`

	// TLS12RSAKeyTransport is true if the server accepts suites where
	// the client encrypts the secret with the server's RSA key. These give
	// no forward secrecy.
	TLS12RSAKeyTransport bool `json:"tls12_rsa_key_transport"`
}

// DHEGroupReport describes one finite-field Diffie-Hellman group the
// server used, by the size of its prime.
type DHEGroupReport struct {
	Bits       int      `json:"bits"`
	Primitives []string `json:"primitives"`
}

// GroupReport describes one key exchange group.
type GroupReport struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	// Primitives are the building blocks this is made of, which the
	// security policy judges.
	Primitives []string `json:"primitives"`
}

// IsPostQuantum reports whether the group is a post-quantum one: ML-KEM on
// its own or in a hybrid with a classical group.
func (g GroupReport) IsPostQuantum() bool {
	return g.Type == groupHybridPQ || g.Type == groupPostQuantum
}

// SignatureReport lists the schemes the server will sign handshakes with.
type SignatureReport struct {
	TLS13 []SchemeReport `json:"tls13"`
	TLS12 []SchemeReport `json:"tls12"`
}

// SchemeReport describes one signature scheme.
type SchemeReport struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Primitives are the building blocks this is made of, which the
	// security policy judges.
	Primitives []string `json:"primitives"`
}

// CipherSuiteListing lists the suites accepted for one TLS version, in the
// order the server picked them.
type CipherSuiteListing struct {
	Version string              `json:"version"`
	Suites  []CipherSuiteReport `json:"suites"`

	// Preference says whose order the Suites are in. The scanner offers the
	// suites in its own order and the server picks one; a server that
	// enforces its own preference picks the same suite whatever order it is
	// offered, while one that follows the client picks the first it likes
	// from the client's list. The scanner offers them once more in the
	// reverse order to find out:
	//
	//	"server"  the server enforces its own order, so Suites is its
	//	          preference
	//	"client"  the server follows the client's order, so Suites is the
	//	          order the scanner offered them in: best first, as a careful
	//	          client would, which is what such a client is given
	//	""        not known: fewer than two suites, or the check got no answer
	Preference string `json:"preference,omitempty"`
}

// The values of CipherSuiteListing.Preference.
const (
	PreferenceServer = "server"
	PreferenceClient = "client"
	// PreferenceUnknownFirst: a client that offered every group, and preferred
	// post-quantum ones, was given the first one here. Whether the server's own order
	// or the client's decided that is not known (VNC and QUIC servers are not asked
	// often enough to tell).
	PreferenceUnknownFirst = "first"
)

// CipherSuiteReport describes one cipher suite, split into its asymmetric
// parts. For TLS 1.3 suites, which have no asymmetric parts, KeyEstablishment
// and Authentication say where in the report to look instead.
type CipherSuiteReport struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	KeyEstablishment string `json:"key_establishment"`
	Authentication   string `json:"authentication"`
	// Primitives are the building blocks this is made of, which the
	// security policy judges.
	Primitives []string `json:"primitives"`
}

// CertificateReport describes one server certificate and its chain.
type CertificateReport struct {
	Subject            string                   `json:"subject"`
	Issuer             string                   `json:"issuer"`
	SerialNumber       string                   `json:"serial_number"`
	DNSNames           []string                 `json:"dns_names"`
	NotBefore          time.Time                `json:"not_before"`
	NotAfter           time.Time                `json:"not_after"`
	PublicKey          certinfo.PublicKeyReport `json:"public_key"`
	SignatureAlgorithm string                   `json:"signature_algorithm"`
	// IssuerKey is the key of the certificate authority that signed this
	// certificate, when its certificate is known (sent by the server, or
	// the root from the trust store); see findIssuer. The signature is
	// only as strong as this key, and a signature algorithm name such as
	// "ECDSA-SHA256" does not say which curve was used.
	IssuerKey *certinfo.PublicKeyReport `json:"issuer_key"`
	// IssuerFingerprint is that certificate's SHA-256 fingerprint, and
	// IssuerMatch how it was found: "signature checked", or "issuer name
	// and key identifier (signature not checked)" (Go does not check SHA-1
	// signatures).
	IssuerFingerprint string `json:"issuer_sha256_fingerprint,omitempty"`
	IssuerMatch       string `json:"issuer_match,omitempty"`
	// SubjectKeyID and AuthorityKeyID are the certificate's key
	// identifiers in hex: its own key's, and its issuer's. The
	// environment CBOM uses them to find the root of a chain the
	// scanning machine did not trust among the roots host scans found.
	SubjectKeyID      string   `json:"subject_key_id,omitempty"`
	AuthorityKeyID    string   `json:"authority_key_id,omitempty"`
	SHA256Fingerprint string   `json:"sha256_fingerprint"`
	SeenDuring        []string `json:"seen_during"`
	TrustedBySystem   bool     `json:"trusted_by_system_roots"`
	VerificationError string   `json:"verification_error,omitempty"`
	// NameNotCovered is the host name or address that a client would look for, if the
	// certificate is not issued for it. VerificationError may give another reason.
	NameNotCovered string            `json:"name_not_covered,omitempty"`
	Chain          []ChainCertReport `json:"chain"`

	// Details is everything else the certificate says, the certificate
	// itself included (see certinfo/details.go).
	Details certinfo.CertificateDetails `json:"details"`
}

// ChainCertReport describes a certificate further up the chain (an
// intermediate or root certificate the server sent, or the root the chain
// leads to in the scanning machine's trust store).
type ChainCertReport struct {
	Subject            string                   `json:"subject"`
	Issuer             string                   `json:"issuer"`
	SerialNumber       string                   `json:"serial_number"`
	NotBefore          time.Time                `json:"not_before"`
	NotAfter           time.Time                `json:"not_after"`
	PublicKey          certinfo.PublicKeyReport `json:"public_key"`
	SignatureAlgorithm string                   `json:"signature_algorithm"`
	// IssuerKey, IssuerFingerprint, IssuerMatch, SubjectKeyID and
	// AuthorityKeyID: see CertificateReport. The issuer is empty for a
	// self-signed root.
	IssuerKey         *certinfo.PublicKeyReport `json:"issuer_key"`
	IssuerFingerprint string                    `json:"issuer_sha256_fingerprint,omitempty"`
	IssuerMatch       string                    `json:"issuer_match,omitempty"`
	SubjectKeyID      string                    `json:"subject_key_id,omitempty"`
	AuthorityKeyID    string                    `json:"authority_key_id,omitempty"`
	// FromTrustStore is true for the root certificate found in the
	// scanning machine's trust store while checking the chain; the
	// server did not send it. Servers rarely send their root, so this is
	// how the root's key is known. Another machine may trust a different
	// root for the same chain.
	FromTrustStore    bool   `json:"from_trust_store"`
	SHA256Fingerprint string `json:"sha256_fingerprint"`

	// Details: see CertificateReport.
	Details certinfo.CertificateDetails `json:"details"`
}

// How a certificate's issuer was found (CertificateReport.IssuerMatch).
const (
	IssuerMatchSignature = "signature checked"
	IssuerMatchName      = "issuer name and key identifier (signature not checked)"
)

// UnansweredPostQuantum starts the problem the QUIC and TLS scans report when
// an offer that decides the answer (an ML-KEM group, or TLS 1.3) got no answer
// though the server answered others. The readiness report looks for it, to
// say "unknown" not "no".
const UnansweredPostQuantum = "the server did not answer some post-quantum offers"

// SaysUnansweredPostQuantum says whether a problem is that one.
func SaysUnansweredPostQuantum(problem string) bool {
	return strings.HasPrefix(problem, UnansweredPostQuantum)
}

// How the problem starts when a QUIC scan got no connection at all: no answer, or an
// answer that led to none.
const (
	NoQUICAnswer = "the server did not answer over QUIC"
	QUICFailed   = "the server answered, but the QUIC connection failed"
	QUICRefused  = "the server answered, but refused the connection (CONNECTION_REFUSED)"
	NoUDPPort    = "Hordwise could not open a UDP port on the scanning machine"
)

// SaysNoQUICAnswer says whether a problem is that nothing answered over QUIC.
func SaysNoQUICAnswer(problem string) bool {
	return strings.HasPrefix(problem, NoQUICAnswer)
}

// SaysNoQUICConnection says whether a problem is any of the four.
func SaysNoQUICConnection(problem string) bool {
	for _, start := range []string{QUICFailed, QUICRefused, NoUDPPort} {
		if strings.HasPrefix(problem, start) {
			return true
		}
	}
	return SaysNoQUICAnswer(problem)
}

// UnansweredTLS12 starts the problem that the VNC scan reports when the server said
// nothing to an offer of TLS 1.2 and classical key exchange, though it answered others.
// It may accept them all the same, so nobody can say that it accepts only post-quantum
// key exchange. (A TLS scan has VersionReport.Unanswered for this.)
const UnansweredTLS12 = "the server did not answer the TLS 1.2 offer"

// UndecidedTLS12 starts the problem the TLS scan reports when the server refused the
// TLS 1.2 offer for a reason that has nothing to do with the version, such as the
// host name. It means the same as UnansweredTLS12 for the answers.
const UndecidedTLS12 = "the scan could not tell whether the server accepts TLS 1.2"

// UnsureOfTLS12 says whether the scan could not tell if the server accepts version 1.2
// (of TLS or DTLS).
func (r *Report) UnsureOfTLS12() bool {
	return slices.ContainsFunc(r.ProtocolVersions, func(v VersionReport) bool {
		return v.Unanswered && (v.Version == "TLS 1.2" || v.Version == "DTLS 1.2")
	}) || slices.ContainsFunc(r.Problems, func(problem string) bool {
		return strings.HasPrefix(problem, UnansweredTLS12) || strings.HasPrefix(problem, UndecidedTLS12)
	})
}

// UnansweredClassical starts the problem the QUIC scan reports when offers of
// classical groups got no answer. The server may accept them all the same, so if no
// other classical group is accepted, nobody can say that it takes only
// post-quantum ones.
const UnansweredClassical = "the server did not answer the offers of"

// SaysUnansweredClassical says whether a problem is that one.
func SaysUnansweredClassical(problem string) bool {
	return strings.HasPrefix(problem, UnansweredClassical)
}

// Why a service that starts in plain text gave no TLS connection. Each starts a
// problem, and the summary lines give the same words as their reason.
const (
	// NoTLS is a clear answer: the service has no TLS at all.
	NoTLS = "the server does not offer TLS"

	// ServerBusy is a server that asked for another try later, at every try.
	ServerBusy = "the server is busy"

	// NoTLSCertificate and MaybeNoTLSCertificate are a server that has TLS, but
	// cannot use it until it has a certificate.
	NoTLSCertificate      = "the server has no certificate for TLS"
	MaybeNoTLSCertificate = "the server may have no certificate for TLS"

	// NotAllowed is a server that takes no connections from the scanning machine, and
	// NeedsDomain a protocol that cannot start without a name that the scan did not have.
	NotAllowed  = "the server does not allow connections from the scanning machine"
	NeedsDomain = "XMPP needs a domain name"

	// NotListening and NoConnection are a port that refused the first connection, and one
	// that nothing answered on. Either can be a firewall's doing.
	NotListening = "nothing is listening on this port, or a firewall is refusing connections to it"
	NoConnection = "Hordwise could not connect to the server"
)

// WhyNotYet are those that say nothing of whether the server has TLS: all but NoTLS.
var WhyNotYet = []string{ServerBusy, NoTLSCertificate, MaybeNoTLSCertificate, NotAllowed, NeedsDomain, NotListening, NoConnection}

// OffersNoTLS says whether the server said clearly that it has no TLS.
func (r *Report) OffersNoTLS() bool {
	return slices.ContainsFunc(r.Problems, func(problem string) bool { return strings.HasPrefix(problem, NoTLS) })
}

// WhyNoTLSYet is why TLS could not be started with a server that may have it, or "".
func (r *Report) WhyNoTLSYet() string {
	for _, problem := range r.Problems {
		for _, why := range WhyNotYet {
			if strings.HasPrefix(problem, why) {
				return why
			}
		}
	}
	return ""
}
