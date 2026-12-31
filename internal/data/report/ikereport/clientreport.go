package ikereport

import (
	"encoding/hex"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/scalar"
)

// This file defines the shape of an IKE *client* report: what a VPN client
// (an IKE "initiator") offered when it connected to hordwise in
// listening mode (see client.go). The server report is in report.go.

// AuthenticationLaterNote is a note on every IKEv2 client. An IKEv1 client's transforms
// show how it authenticates.
const AuthenticationLaterNote = "Hordwise cannot see how the client authenticates (a certificate, a pre-shared key or EAP), as the client says it later and encrypted."

// ClientReport is the result of reading one IKE client's first message.
type ClientReport struct {
	// Version is "IKEv2" or "IKEv1".
	Version string `json:"version"`

	// Proposals are the client's offers, in its order of preference. In
	// IKEv2 each proposal lists one or more algorithms of each type, and
	// the server picks one of each from a single proposal.
	Proposals []ClientProposal `json:"proposals"`

	// KeyEstablishmentSent is the group the client sent a public key for
	// straight away: its first choice. (IKEv2, and IKEv1 Aggressive Mode.)
	KeyEstablishmentSent  *AlgorithmReport `json:"key_establishment_sent"`
	KeyEstablishmentBytes scalar.Bits      `json:"key_establishment_bytes"`

	// SignatureHashes are the hashes the client supports for signature
	// (certificate) authentication (RFC 7427).
	SignatureHashes []AlgorithmReport `json:"signature_hashes"`

	// IKEv1Transforms lists an IKEv1 client's offers, one line each
	// ("AES-CBC 256-bit, SHA2-256, pre-shared key, MODP-2048"). IKEv1 as
	// a whole is classified (IKEv1Class), not each offer.
	IKEv1Transforms []string `json:"ikev1_transforms"`
	IKEv1Mode       string   `json:"ikev1_mode,omitempty"`

	// Features lists protocol features the client announced, and
	// VendorIDs the vendor ID payloads it sent (named where known).
	Features  []string `json:"features"`
	VendorIDs []string `json:"vendor_ids"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`
}

// SplitTransforms gives the four parts of each IKEv1 transform: its encryption, hash,
// authentication and group. It returns nil if one of them does not have four.
func (r *ClientReport) SplitTransforms() [][]string {
	rows := [][]string{}
	for _, transform := range r.IKEv1Transforms {
		parts := strings.Split(transform, ", ")
		if len(parts) != 4 {
			return nil
		}
		rows = append(rows, parts)
	}
	return rows
}

// SplitVendorID gives the two parts of an entry of VendorIDs: what the vendor ID stands
// for, or "" if that is not known, and the ID itself in hexadecimal.
func SplitVendorID(entry string) (name, id string) {
	isHex := func(text string) bool {
		_, err := hex.DecodeString(text)
		return err == nil
	}
	if at := strings.LastIndex(entry, " ("); at >= 0 && strings.HasSuffix(entry, ")") {
		if id := entry[at+2 : len(entry)-1]; isHex(id) {
			return entry[:at], id
		}
	}
	if isHex(entry) {
		return "", entry
	}
	return entry, ""
}

// ClientProposal is one IKEv2 proposal from a client.
type ClientProposal struct {
	Number           int               `json:"number"`
	Encryption       []AlgorithmReport `json:"encryption"`
	PRF              []AlgorithmReport `json:"prf"`
	Integrity        []AlgorithmReport `json:"integrity"`
	KeyEstablishment []AlgorithmReport `json:"key_establishment"`

	// AdditionalKeyEstablishmentMethods are the extra key exchange rounds (RFC 9370),
	// which is how IKEv2 adds post-quantum ML-KEM.
	AdditionalKeyEstablishmentMethods []AdditionalKeyEstablishment `json:"additional_key_establishment"`
}

// AdditionalKeyEstablishment is one extra key exchange round (transform types 6
// to 12, "ADDKE1" to "ADDKE7").
type AdditionalKeyEstablishment struct {
	Round      int               `json:"round"`
	Algorithms []AlgorithmReport `json:"algorithms"`
	// Optional is true if the client also offered "none" for this round,
	// meaning it will go ahead without it if the server prefers.
	Optional bool `json:"optional"`
}
