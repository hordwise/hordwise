package signingreport

import (
	"time"

	"github.com/hordwise/hordwise/internal/data/report/scalar"
)

// ImageSigning is which container images Podman and the programs that share its
// settings (Skopeo, Buildah) accept, and the keys they check signatures with.
type ImageSigning struct {
	Policies []ImagePolicy `json:"policies"`
	Keys     []ImageKey    `json:"keys"`
}

// ImagePolicy is one policy.json that is in force: the machine's, or that of a user who has
// one of their own.
type ImagePolicy struct {
	File string `json:"file"`
	// User is whose own it is; empty for the machine's, which everyone else has.
	User    string `json:"user,omitempty"`
	NotRead string `json:"not_read,omitempty"`

	// OtherRegistries is what happens to an image from a registry that the policy does not
	// name: one of the Images constants, or empty if NotRead says why it is not known.
	OtherRegistries string `json:"other_registries,omitempty"`
	// The registries (or parts of one) that it names and asks no signature of, and those
	// whose images it refuses. Those that need a signature are with the keys.
	UnsignedRegistries []string `json:"unsigned_registries"`
	RefusedRegistries  []string `json:"refused_registries"`
}

// What a policy does with an image.
const (
	ImagesUnsigned = "accepted unsigned"
	ImagesRefused  = "refused"
	ImagesSigned   = "signature required"
)

// ImageKey is a key that signatures of images are checked with: a Sigstore or an OpenPGP key,
// or a certificate authority whose certificates may sign.
type ImageKey struct {
	// Use is what the key signs: one of the Use constants.
	Use string `json:"use"`

	// Algorithm is empty when NotRead says why it is not known.
	Algorithm string      `json:"algorithm,omitempty"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`
	NotRead   string      `json:"not_read,omitempty"`

	// Fingerprint is an OpenPGP key's own, or the SHA-256 of a Sigstore key (its
	// SubjectPublicKeyInfo) or of a certificate. Name is an OpenPGP key's user ID or a
	// certificate's subject; a Sigstore key has none.
	Fingerprint string `json:"fingerprint,omitempty"`
	Name        string `json:"name,omitempty"`
	Subkey      bool   `json:"subkey"`

	Expires time.Time `json:"expires,omitzero"`
	// With an expired or revoked key no image is accepted: it is listed but not graded. A
	// Fulcio authority is never marked as expired, as what was signed in time still counts.
	Expired bool `json:"expired"`
	Revoked bool `json:"revoked"`

	// Certificate has the rest of a certificate authority's certificate.
	Certificate *ImageAuthority `json:"certificate,omitempty"`

	TrustedBy []ImageKeySource `json:"trusted_by"`
}

// What an image key signs.
const (
	UseImages    = "image signatures"
	UseLog       = "log of signatures"             // Rekor, the public record of what was signed
	UseFulcio    = "certificate authority, Fulcio" // issues certificates that last minutes
	UseAuthority = "certificate authority"
)

// ImageAuthority is what a certificate says beside its name, key and end date.
type ImageAuthority struct {
	Issuer             string    `json:"issuer"`
	NotBefore          time.Time `json:"not_before"`
	SerialNumber       string    `json:"serial_number"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
}

// ImageKeySource is a file a key was found in, and the policy that names it.
type ImageKeySource struct {
	File   string `json:"file"`
	Policy string `json:"policy"`
	// User is whose policy it is; empty for the machine's.
	User string `json:"user,omitempty"`
	// Registries are what the key is for, as the policy names them. OtherRegistries stands
	// for every one that it does not name.
	Registries []string `json:"registries"`
}

// OtherRegistries is what ImageKeySource.Registries calls the registries a policy does not
// name.
const OtherRegistries = "any other registry"

// PartImageKey is the name the policy's verdicts use for these (see the other parts).
const PartImageKey = "image_signing_key" // ImageKeyItem

// ImageKeyItem is an image-signing key, as judged: what it signs, its fingerprint and key.
func ImageKeyItem(k ImageKey, key string) string {
	return k.Use + " " + k.Fingerprint + " (" + key + ")"
}
