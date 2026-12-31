package tlsscan

// A server may hold several certificates, one for each kind of key (RSA, ECDSA,
// ML-DSA). Up to TLS 1.2 the scan sees them all, as certificates are not encrypted
// there. In TLS 1.3 only a handshake that is followed further shows one
// (tls13fetch.go), and it shows the one that the server prefers for that client.
//
// This file asks for the others. A signature scheme fits one kind of key in
// TLS 1.3, so an offer of nothing but the schemes of one kind gets the certificate
// with that key. The scan already knows which schemes the server accepts, so there
// is one more connection for each kind that it accepts and has not shown yet:
// none at all for most servers.

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// rsaPSSOnly is the kind of an RSA key whose certificate allows only RSA-PSS
// signatures. TLS 1.3 has other schemes for it than for an ordinary RSA key.
const rsaPSSOnly = "RSA-PSS"

// readOtherCertificates adds the server's TLS 1.3 certificates of the kinds that
// have not been seen.
func (s *Scanner) readOtherCertificates(report *tlsreport.Report, certificates *certificateCollection) {
	kinds := []string{} // in the order of the report's list
	schemes := map[string][]uint16{}
	for _, scheme := range tlsreport.SignatureSchemes {
		kind := keyKindOf(scheme)
		accepted := slices.ContainsFunc(report.SignatureSchemes.TLS13, func(r tlsreport.SchemeReport) bool { return r.ID == tlsreport.HexID(scheme.ID) })
		if kind == "" || !accepted || certificates.hasKind(kind) {
			continue
		}
		if schemes[kind] == nil {
			kinds = append(kinds, kind)
		}
		schemes[kind] = append(schemes[kind], scheme.ID)
	}

	for _, kind := range kinds {
		if s.blocked != nil {
			return // that has been reported
		}
		chain, err := s.fetchCertificatesWithOwnTLS13(report.KeyEstablishment.TLS13Groups, schemes[kind])
		var alert *encryptedAlertError
		switch {
		case errors.As(err, &alert):
			// It went on with the handshake, and then found that it has no such
			// certificate.
		case err != nil && s.blocked == nil:
			s.addProblem("Hordwise could not read the server's " + kind + " certificate, and this report leaves it out: " + err.Error())
			s.incomplete = coverage.Add(s.incomplete, coverage.CertificateNotRead)
		case err == nil:
			name := "TLS"
			if s.Datagram {
				name = "DTLS"
			}
			certificates.add(chain, name+" 1.3 handshake read by Hordwise")
			if keyKind(chain[0]) != kind {
				return // the server sends the same one whatever it is asked for
			}
		}
	}
}

// keyKindOf is the kind of key that a signature scheme needs in TLS 1.3, or "" for
// a scheme that TLS 1.3 does not sign a handshake with.
func keyKindOf(scheme tlsreport.SignatureSchemeInfo) string {
	switch first := scheme.Primitives[0]; {
	case first == "ECDSA" && len(scheme.Primitives) == 3:
		return "ECDSA " + scheme.Primitives[1] // each scheme has its own curve
	case strings.HasPrefix(scheme.Name, "rsa_pss_rsae_"):
		return "RSA"
	case strings.HasPrefix(scheme.Name, "rsa_pss_pss_"):
		return rsaPSSOnly
	case first == "ECDSA", first == "RSA", first == "DSA":
		return ""
	default:
		return first // Ed25519, Ed448 and each size of ML-DSA
	}
}

// keyKind is the kind of a certificate's key, in the same words.
func keyKind(certificate *x509.Certificate) string {
	key := certinfo.DescribePublicKey(certificate)
	switch key.Algorithm {
	case "ECDSA":
		return "ECDSA " + key.Curve
	case "RSA":
		if _, ordinary := certificate.PublicKey.(*rsa.PublicKey); !ordinary {
			return rsaPSSOnly
		}
	}
	return key.Algorithm
}

// hasKind says whether a certificate with this kind of key has been seen.
func (c *certificateCollection) hasKind(kind string) bool {
	return slices.ContainsFunc(c.order, func(fingerprint string) bool { return keyKind(c.chains[fingerprint][0]) == kind })
}
