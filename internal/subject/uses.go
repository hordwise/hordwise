package subject

import (
	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// The uses a subject classifies something as, where the policy has
// different rules for each (see ClassAs in Classifier). The policy's own
// names for them are these; its documentation says what each means.
const (
	UseKeyEstablishment                 = "key-establishment"
	UseEndEntity                        = "end-entity"
	UseCertificateAuthority             = "certificate-authority"
	UseCertificateAuthorityRoot         = "certificate-authority-root"
	UseCertificateAuthorityIntermediate = "certificate-authority-intermediate"
	UseHybridClassical                  = "hybrid-classical"
	UseSoftwareSigning                  = "software-signing"
	// UseClassicalFallback: classical key exchange, where whoever prefers post-quantum gets it
	// (fallback.go).
	UseClassicalFallback = "classical-fallback"
	// UseTLS12Fallback: TLS 1.2, and the classical key exchange inside it, where
	// the same is true.
	UseTLS12Fallback = "tls-1.2-fallback"
	// UseWindowsDTLS: DTLS 1.2 in Windows' own TLS (SChannel), which has no DTLS 1.3
	// that could take its place.
	UseWindowsDTLS = "windows-dtls"
	// UseStrongMAC and UseWeakMAC: an SSH or IKE cipher whose MAC is
	// chosen separately (see CipherUse).
	UseStrongMAC = "strong-mac"
	UseWeakMAC   = "weak-mac"
	// UseKerberos: an encryption type of Kerberos: its cipher and its checksum.
	UseKerberos = "kerberos"
)

// ToFix is the advice at the end of a setting's reason: how to have it allow
// post-quantum key exchange. It is "" when the policy file does not trust the
// key exchange that following the advice would switch on.
func ToFix(trust judgement.Trust, advice string) string {
	if !trust.HasKEM(catalogue.TLSDefault) {
		return ""
	}
	return wording.Advice + advice
}
