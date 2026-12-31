package ikereport

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// This file defines the shape of the IKE scan results. The structures here
// are turned straight into JSON: the `json:"..."` tags give each field its
// JSON name.

// Report is the result of scanning one IKE (IPsec VPN) server.
type Report struct {
	// IKEv2Supported is true if the server answered in IKEv2 and did not
	// refuse everything offered.
	IKEv2Supported bool `json:"ikev2_supported"`

	// IKEv2Refused is true if the server answered in IKEv2 but accepted
	// nothing. A server set up for IKEv1 only answers like this.
	IKEv2Refused bool `json:"ikev2_refused"`

	// IKEv1 says whether the server also (or only) speaks the deprecated
	// IKEv1, and IKEv1Detected is true if it does. The security policy
	// decides how that is classified.
	IKEv1         string `json:"ikev1"`
	IKEv1Detected bool   `json:"ikev1_detected"`

	// The algorithms the server accepts.
	KeyEstablishment            []AlgorithmReport `json:"key_establishment"`
	PostQuantumKeyEstablishment []AlgorithmReport `json:"post_quantum_key_establishment"`
	Encryption                  []AlgorithmReport `json:"encryption"`
	PRF                         []AlgorithmReport `json:"prf"`
	Integrity                   []AlgorithmReport `json:"integrity"`

	// PostQuantumRequired says whether the server refuses an exchange
	// without ML-KEM. It is absent when the server accepts no ML-KEM, when
	// the check got no clear answer, and in results from releases that did
	// not check.
	PostQuantumRequired *bool `json:"post_quantum_required"`

	// PostQuantumPreferred says whether the server chose ML-KEM when offered
	// it first and a classical exchange second: what a client that prefers
	// ML-KEM gets. It is absent when ML-KEM is required or not accepted, when
	// the check got no clear answer, and in results from releases that did
	// not check.
	PostQuantumPreferred *bool `json:"post_quantum_preferred,omitempty"`

	// SignatureHashes are the hashes the server says it supports for
	// signature (certificate) authentication.
	SignatureHashes []AlgorithmReport `json:"signature_hashes"`

	// CertificateRequested is true if the server asked for a certificate,
	// which suggests it offers certificate authentication.
	CertificateRequested bool `json:"certificate_requested"`

	// CertificateAuthoritiesRequested counts the CAs the server named.
	CertificateAuthoritiesRequested int `json:"certificate_authorities_requested"`

	// ServerChoice is what the server picked when offered everything.
	ServerChoice *ServerChoiceReport `json:"server_choice"`

	// Features lists protocol features the server announced.
	Features []string `json:"features"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// Incomplete says why this scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`

	// Silent is set when nothing at all came back, in IKEv2 or IKEv1.
	Silent bool `json:"-"`
}

// RequiresPostQuantum is true only if the scan showed that the server
// refuses an exchange without ML-KEM. Not knowing is not requiring.
func (r *Report) RequiresPostQuantum() bool {
	return r.PostQuantumRequired != nil && *r.PostQuantumRequired
}

// UnansweredPostQuantum starts the problem the scan reports when the server
// gave no answer to offers of ML-KEM, though it answered others.
const UnansweredPostQuantum = tlsreport.UnansweredPostQuantum

// PostQuantumUnanswered says whether that happened. Whether the server
// supports ML-KEM is then not known, unless another offer was accepted.
func (r *Report) PostQuantumUnanswered() bool {
	return slices.ContainsFunc(r.Problems, tlsreport.SaysUnansweredPostQuantum)
}

// AlgorithmReport describes one accepted algorithm.
type AlgorithmReport struct {
	Name    string      `json:"name"`
	ID      int         `json:"id"`
	KeyBits scalar.Bits `json:"key_bits"`

	// Primitives are the building blocks this is made of, which the
	// security policy judges.
	Primitives []string `json:"primitives"`
}

// NoIKEv2Answer starts the problem of a server that said nothing in IKEv2.
const NoIKEv2Answer = "the server did not answer over IKEv2"

// IKEv2Silent says whether the server said nothing in IKEv2, which does not show that
// it lacks IKEv2.
func (r *Report) IKEv2Silent() bool {
	return slices.ContainsFunc(r.Problems, func(problem string) bool {
		return strings.HasPrefix(problem, NoIKEv2Answer)
	})
}

// OnlyCookies starts the problem of a server that answered in IKEv2 with nothing but
// requests to send a cookie back.
const OnlyCookies = "the server answered in IKEv2, but only to ask for a cookie"

// AskedOnlyForCookies says whether that happened. Nothing is known of such a server.
func (r *Report) AskedOnlyForCookies() bool {
	return slices.ContainsFunc(r.Problems, func(problem string) bool { return strings.HasPrefix(problem, OnlyCookies) })
}

// IKEv1Refused is Report.IKEv1 for a server that answers in IKEv1 without accepting
// anything. It is not classified: IKEv1 may well be switched off.
const IKEv1Refused = "answered in IKEv1 but accepted nothing offered: IKEv1 may be switched off, or on with other algorithms"

// ServerChoiceReport is the server's own pick from a full offer.
type ServerChoiceReport struct {
	Encryption       string `json:"encryption"`
	PRF              string `json:"prf"`
	Integrity        string `json:"integrity,omitempty"`
	KeyEstablishment string `json:"key_establishment"`
}

// AcceptsMLKEM says whether ML-KEM was accepted, as the first exchange or
// as an additional one.
func (r *Report) AcceptsMLKEM() bool {
	for _, list := range [][]AlgorithmReport{r.KeyEstablishment, r.PostQuantumKeyEstablishment} {
		for _, algorithm := range list {
			if catalogue.HasKEM(algorithm.Primitives) {
				return true
			}
		}
	}
	return false
}
