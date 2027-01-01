package sshreport

// This file describes SSH algorithm names in plain words.
//
// SSH algorithms are named with text, such as "curve25519-sha256" or
// "rsa-sha2-512", so there is no number to decode. We just add a short
// description of what kind of algorithm each one is. Names we do not
// recognise are still reported, with the type "unknown".

import (
	"fmt"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/scalar"
)

// Key exchange types: the values of AlgorithmReport.Type for a key
// exchange (see KeyEstablishmentType).
const (
	TypeHybridMLKEM   = "hybrid post-quantum (ML-KEM + elliptic curve)"
	TypeHybridNTRU    = "hybrid post-quantum (NTRU Prime + elliptic curve)"
	TypeHybridKyber   = "hybrid post-quantum (Kyber + elliptic curve)" // the drafts of ML-KEM
	TypePostQuantum   = "post-quantum"
	TypeEllipticCurve = "elliptic curve Diffie-Hellman"
	TypeFiniteField   = "finite-field Diffie-Hellman"
	TypeGroupExchange = TypeFiniteField + ServerChoosesGroup
	TypeGSSAPI        = "GSS-API (for example Kerberos)"
	TypeRSA           = "RSA key transport"
	TypeUnknown       = "unknown"
)

// ServerChoosesGroup ends the type of a group exchange, for programs that read the
// results. The reports leave it out, as the description says so too.
const ServerChoosesGroup = ", group chosen by server"

// GroupNotMeasured starts the note on a group exchange whose group was not seen. The reason
// follows.
const GroupNotMeasured = "For diffie-hellman-group-exchange methods, the server chooses the group, and Hordwise could not measure its size"

// IsGroupExchange says whether a method is a group exchange that Hordwise can measure.
func IsGroupExchange(name string) bool {
	primitives := keyEstablishmentPrimitives[name]
	return len(primitives) > 0 && primitives[0] == groupUnknown
}

// SetGroup fills in the size of the group that the server gave, and puts primitive, the
// building block that a policy judges it by, in place of the one for an unknown group.
func (r *Report) SetGroup(bits int, primitive string) {
	r.GroupExchangeBits = scalar.Bits(bits)
	for i := range r.KeyEstablishment {
		method := &r.KeyEstablishment[i]
		if !IsGroupExchange(method.Name) {
			continue
		}
		method.Description = fmt.Sprintf("%d-bit group or larger, chosen by the server", bits)
		method.Primitives = append([]string{primitive}, keyEstablishmentPrimitives[method.Name][1:]...)
	}
}

// groupUnknown is the building block of a group exchange whose group was not measured.
const groupUnknown = "FFDH-server-chosen"

// keyEstablishmentDetails gives extra detail for well-known key exchange names.
var keyEstablishmentDetails = map[string]string{
	"mlkem768x25519-sha256":                "ML-KEM-768 combined with X25519",
	"mlkem768nistp256-sha256":              "ML-KEM-768 combined with NIST P-256",
	"mlkem1024nistp384-sha384":             "ML-KEM-1024 combined with NIST P-384",
	"sntrup761x25519-sha512":               "Streamlined NTRU Prime combined with X25519",
	"sntrup761x25519-sha512@openssh.com":   "Streamlined NTRU Prime combined with X25519",
	"curve25519-sha256":                    "X25519",
	"curve25519-sha256@libssh.org":         "X25519",
	"curve448-sha512":                      "X448",
	"ecdh-sha2-nistp256":                   "NIST P-256",
	"ecdh-sha2-nistp384":                   "NIST P-384",
	"ecdh-sha2-nistp521":                   "NIST P-521",
	"diffie-hellman-group1-sha1":           "1024-bit group (weak)",
	"diffie-hellman-group14-sha1":          "2048-bit group",
	"diffie-hellman-group14-sha256":        "2048-bit group",
	"diffie-hellman-group15-sha512":        "3072-bit group",
	"diffie-hellman-group16-sha512":        "4096-bit group",
	"diffie-hellman-group17-sha512":        "6144-bit group",
	"diffie-hellman-group18-sha512":        "8192-bit group",
	"diffie-hellman-group-exchange-sha1":   "group size chosen by the server",
	"diffie-hellman-group-exchange-sha256": "group size chosen by the server",
}

// extensionMarkers are names that appear in the key exchange list but are
// not algorithms. They are signals that the server (names ending "-s") or
// the client (names ending "-c") supports a protocol feature, so we report
// them separately.
var extensionMarkers = map[string]string{
	"ext-info-s":                   "The server accepts extra information from the client (RFC 8308).",
	"ext-info-c":                   "The client accepts extra information from the server, such as which signature algorithms it supports (RFC 8308).",
	"kex-strict-s-v00@openssh.com": "The server supports strict key exchange, which protects against the Terrapin attack.",
	"kexguess2@matt.ucc.asn.au":    "It supports Dropbear's rule for guessing the key establishment method, which saves a round trip.",
	"kex-strict-c-v00@openssh.com": "The client supports strict key exchange, which protects against the Terrapin attack.",
}

// KeyEstablishmentType says what kind of key exchange an algorithm name is.
func KeyEstablishmentType(name string) string {
	switch {
	case strings.Contains(name, "mlkem") || strings.Contains(name, "sntrup") || strings.Contains(name, "kyber"):
		switch {
		case !strings.Contains(name, "x25519") && !strings.Contains(name, "nistp"):
			return TypePostQuantum
		case strings.Contains(name, "sntrup"):
			return TypeHybridNTRU
		case strings.Contains(name, "kyber"):
			return TypeHybridKyber
		}
		return TypeHybridMLKEM
	case strings.HasPrefix(name, "curve25519") || strings.HasPrefix(name, "curve448") || strings.HasPrefix(name, "ecdh-"):
		return TypeEllipticCurve
	case strings.HasPrefix(name, "diffie-hellman-group-exchange"):
		return TypeGroupExchange
	case strings.HasPrefix(name, "diffie-hellman-group"):
		return TypeFiniteField
	case strings.HasPrefix(name, "gss-"):
		return TypeGSSAPI
	case strings.HasPrefix(name, "rsa"):
		return TypeRSA
	}
	return TypeUnknown
}

// mldsaCertificate is the certificate form of "ssh-mldsa44-ed25519", which,
// unlike the others, has no "-v01@openssh.com" in it.
const (
	mldsaKeyType     = "ssh-mldsa44-ed25519"
	mldsaCertificate = mldsaKeyType + "-cert"
)

// certificateSuffix marks OpenSSH certificate versions of host key types.
const certificateSuffix = "-cert-v01@openssh.com"

// goCertificateSuffix marks those that Go's ssh package has of its own, for ML-DSA.
const goCertificateSuffix = "-cert-v01@golang.org"

// hostKeyAlgorithmDetails describes well-known host key algorithm names
// (without any certificate suffix).
var hostKeyAlgorithmDetails = map[string]string{
	"ssh-ed25519":                        "Ed25519",
	"ssh-ed448":                          "Ed448",
	"ecdsa-sha2-nistp256":                "ECDSA with NIST P-256",
	"ecdsa-sha2-nistp384":                "ECDSA with NIST P-384",
	"ecdsa-sha2-nistp521":                "ECDSA with NIST P-521",
	"rsa-sha2-256":                       "RSA with SHA-256",
	"rsa-sha2-512":                       "RSA with SHA-512",
	"ssh-rsa":                            "RSA with SHA-1 (legacy)",
	"ssh-dss":                            "DSA (legacy, weak)",
	"ssh-mldsa44-ed25519":                "ML-DSA-44 with Ed25519 (post-quantum, hybrid)",
	"ssh-mldsa-44":                       "ML-DSA-44 (post-quantum)",
	"ssh-mldsa-65":                       "ML-DSA-65 (post-quantum)",
	"ssh-mldsa-87":                       "ML-DSA-87 (post-quantum)",
	"sk-ssh-ed25519@openssh.com":         "Ed25519, on a hardware security key",
	"sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA with NIST P-256, on a hardware security key",
}

// hostKeyBaseName removes the OpenSSH certificate suffix from a host key
// algorithm name, giving the plain algorithm. The hardware security key
// types need care: the certificate version of "sk-ssh-ed25519@openssh.com"
// is "sk-ssh-ed25519-cert-v01@openssh.com", so after removing the suffix
// the "@openssh.com" has to be put back.
func hostKeyBaseName(name string) string {
	if name == mldsaCertificate {
		return strings.TrimSuffix(name, "-cert") // the one name with its own form
	}
	if base, is := strings.CutSuffix(name, goCertificateSuffix); is {
		return base
	}
	base := strings.TrimSuffix(name, certificateSuffix)
	if base != name && strings.HasPrefix(base, "sk-") {
		base += "@openssh.com"
	}
	return base
}

// DescribeHostKeyAlgorithm returns a plain description of a host key
// algorithm name.
func DescribeHostKeyAlgorithm(name string) string {
	base := hostKeyBaseName(name)
	description, known := hostKeyAlgorithmDetails[base]
	if !known {
		if strings.HasPrefix(base, "x509v3-") {
			description = "X.509 certificate (" + strings.TrimPrefix(base, "x509v3-") + ")"
		} else {
			description = TypeUnknown
		}
	}
	if base != name {
		description += ", as an OpenSSH certificate"
	}
	return description
}

// ---------------------------------------------------------------------------
// Primitives: the building blocks of each algorithm
// ---------------------------------------------------------------------------
//
// The security policy (see the policy package) classifies building blocks
// such as "P-256" or "SHA-1". These tables say which building blocks each
// SSH algorithm is made of. They describe facts, not policy. Names not
// listed here are reported as "not covered by the policy".

// keyEstablishmentPrimitives gives the building blocks of each key exchange.
var keyEstablishmentPrimitives = map[string][]string{
	"mlkem768x25519-sha256":                {"ML-KEM-768", "X25519", "SHA-256"},
	"mlkem768nistp256-sha256":              {"ML-KEM-768", "P-256", "SHA-256"},
	"mlkem1024nistp384-sha384":             {"ML-KEM-1024", "P-384", "SHA-384"},
	"sntrup761x25519-sha512":               {"sntrup761", "X25519", "SHA-512"},
	"sntrup761x25519-sha512@openssh.com":   {"sntrup761", "X25519", "SHA-512"},
	"curve25519-sha256":                    {"X25519", "SHA-256"},
	"curve25519-sha256@libssh.org":         {"X25519", "SHA-256"},
	"curve448-sha512":                      {"X448", "SHA-512"},
	"ecdh-sha2-nistp256":                   {"P-256", "SHA-256"},
	"ecdh-sha2-nistp384":                   {"P-384", "SHA-384"},
	"ecdh-sha2-nistp521":                   {"P-521", "SHA-512"},
	"diffie-hellman-group1-sha1":           {"FFDH-1024", "SHA-1"},
	"diffie-hellman-group14-sha1":          {"FFDH-2048", "SHA-1"},
	"diffie-hellman-group14-sha256":        {"FFDH-2048", "SHA-256"},
	"diffie-hellman-group15-sha512":        {"FFDH-3072", "SHA-512"},
	"diffie-hellman-group16-sha512":        {"FFDH-4096", "SHA-512"},
	"diffie-hellman-group17-sha512":        {"FFDH-6144", "SHA-512"},
	"diffie-hellman-group18-sha512":        {"FFDH-8192", "SHA-512"},
	"diffie-hellman-group-exchange-sha1":   {groupUnknown, "SHA-1"},
	"diffie-hellman-group-exchange-sha256": {groupUnknown, "SHA-256"},
}

// hostKeyAlgorithmPrimitives gives the building blocks of each host key
// algorithm (without any certificate suffix).
var hostKeyAlgorithmPrimitives = map[string][]string{
	"ssh-ed25519":                        {"Ed25519"},
	"ssh-ed448":                          {"Ed448"},
	"ssh-mldsa44-ed25519":                {"ML-DSA-44"}, // with Ed25519: the classical half is not judged, as for a hybrid key exchange
	"ssh-mldsa-44":                       {"ML-DSA-44"}, // Go's ssh package has these three; OpenSSH does not (10.6)
	"ssh-mldsa-65":                       {"ML-DSA-65"},
	"ssh-mldsa-87":                       {"ML-DSA-87"},
	"ecdsa-sha2-nistp256":                {"ECDSA", "P-256", "SHA-256"},
	"ecdsa-sha2-nistp384":                {"ECDSA", "P-384", "SHA-384"},
	"ecdsa-sha2-nistp521":                {"ECDSA", "P-521", "SHA-512"},
	"rsa-sha2-256":                       {"RSA", "PKCS1-v1.5", "SHA-256"},
	"rsa-sha2-512":                       {"RSA", "PKCS1-v1.5", "SHA-512"},
	"ssh-rsa":                            {"RSA", "PKCS1-v1.5", "SHA-1"},
	"ssh-dss":                            {"DSA", "SHA-1"},
	"sk-ssh-ed25519@openssh.com":         {"Ed25519"},
	"sk-ecdsa-sha2-nistp256@openssh.com": {"ECDSA", "P-256", "SHA-256"},
}

// primitivesForKeyEstablishment returns the building blocks of a key exchange
// name. GSS-API (Kerberos) key exchanges have many name variants, so they
// are recognised by their prefix.
func primitivesForKeyEstablishment(name string) []string {
	if primitives, found := keyEstablishmentPrimitives[name]; found {
		return primitives
	}
	if strings.HasPrefix(name, "gss-") {
		return []string{"GSS-API"}
	}
	return nil
}

// primitivesForHostKeyAlgorithm returns the building blocks of a host key
// algorithm name. OpenSSH certificate versions use the same algorithms.
func primitivesForHostKeyAlgorithm(name string) []string {
	return hostKeyAlgorithmPrimitives[hostKeyBaseName(name)]
}

// AllPrimitives lists every building block in the tables above. The tests
// use it to check the built-in policy covers them all.
func AllPrimitives() []string {
	all := append([]string{"GSS-API"}, symmetricPrimitives()...)
	for _, primitives := range keyEstablishmentPrimitives {
		all = append(all, primitives...)
	}
	for _, primitives := range hostKeyAlgorithmPrimitives {
		all = append(all, primitives...)
	}
	return all
}

// AllAlgorithmNames lists the key exchange and host key algorithm names the
// tables above know (a certificate form of each host key algorithm too),
// and the cipher and MAC names of symmetric.go. A
// server can offer others, which are reported with no building blocks. A
// policy file's "algorithms" rules are matched against the names, so the
// policy package uses the list to catch a misspelt one.
func AllAlgorithmNames() []string {
	names := []string{}
	for name := range keyEstablishmentPrimitives {
		names = append(names, name)
	}
	for name := range hostKeyAlgorithmPrimitives {
		names = append(names, name)
		if !strings.HasSuffix(name, certificateSuffix) && name != mldsaCertificate {
			names = append(names, certificateName(name))
		}
	}
	return append(names, symmetricNames()...)
}

// KeyEstablishmentDescription gives extra detail about a well-known key exchange
// name, or "" for others.
func KeyEstablishmentDescription(name string) string {
	return keyEstablishmentDetails[name]
}

// ExtensionMarker says whether a name in the key exchange list is not a key
// exchange at all but a marker that turns on a protocol extension (such as
// "ext-info-c" or the strict key exchange marker), and if so what it does.
func ExtensionMarker(name string) (description string, isMarker bool) {
	description, isMarker = extensionMarkers[name]
	return description, isMarker
}
