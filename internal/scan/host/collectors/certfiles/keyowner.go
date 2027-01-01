package certfiles

// Which certificate a private key belongs to. A file often holds a server's certificate with those
// of the authorities above it, and one private key, in the file or beside it.

import (
	"bytes"
	"crypto/x509"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/scan/host/certificates"
	"github.com/hordwise/hordwise/internal/scan/host/keyfiles"
)

// keyOwner is the certificate that a private key belongs to, by its place in the file, and the file
// that the key is in. certificate is -1 if that is not known.
type keyOwner struct {
	certificate int
	keyFile     string
}

// keyHolder finds the owner of the private key in a certificate file, or in the key file beside it.
// inFile describes the one in the file, nil if that is still to do.
//
// A key file is never read far enough to compare the two halves. What is known is the kind of key,
// and that a file of several certificates holds a chain: the key is then that of the certificate
// which signed none of the others. If that leaves more than one, nothing is claimed.
func keyHolder(root, path string, inFile *keyfiles.Key, file certificates.DiskFile, beside string) keyOwner {
	none, owner := keyOwner{certificate: -1}, keyOwner{certificate: -1}
	kind := keyfiles.Key{}
	switch {
	case file.PrivateKeys == 1:
		owner.keyFile = path
		switch {
		case inFile != nil:
			kind = *inFile
		case !certificates.IsKeystore(path):
			kind, _ = keyfiles.Describe(inRoot(root, path)) // after the certificates
		}
	case file.PrivateKeys == 0 && beside != "":
		owner.keyFile = beside
		// One that cannot be read, or whose password hides its kind, is known by its name alone.
		kind, _ = keyfiles.Describe(inRoot(root, beside))
	default:
		return none
	}
	for i, c := range file.Certificates {
		if !isOfKind(c, kind) || signedAnother(c, file.Certificates) {
			continue
		}
		if owner.certificate >= 0 && !c.Equal(file.Certificates[owner.certificate]) {
			return none
		}
		if owner.certificate < 0 {
			owner.certificate = i
		}
	}
	if owner.certificate < 0 {
		return none
	}
	return owner
}

// isOfKind says whether a certificate's key can be one of this kind. Any can if the kind is not known.
func isOfKind(c *x509.Certificate, kind keyfiles.Key) bool {
	public := certinfo.DescribePublicKey(c)
	return kind.Algorithm == "" || public.Algorithm == kind.Algorithm &&
		(kind.Bits == 0 || int(public.Bits) == 0 || int(public.Bits) == kind.Bits) && (kind.Curve == "" || public.Curve == kind.Curve)
}

// signedAnother says whether a certificate names itself as the issuer of another one in the file.
// The names are enough: the file is a chain or it is not, and a wrong name only leaves more than one.
func signedAnother(c *x509.Certificate, all []*x509.Certificate) bool {
	for _, other := range all {
		if !other.Equal(c) && len(c.RawSubject) > emptyName && bytes.Equal(other.RawIssuer, c.RawSubject) {
			return true
		}
	}
	return false
}

// emptyName is the length of a name with nothing in it.
const emptyName = 2
