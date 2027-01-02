package certfiles

// Which certificate a private key belongs to. A file often holds a server's certificate with those
// of the authorities above it, and one private key, in the file or beside it.

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"slices"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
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
// An RSA key file gives its public number, which settles it. Of any other, only the kind of key is
// known, and that a file of several certificates holds a chain: the key is then that of the
// certificate which signed none of the others. If that leaves more than one, nothing is claimed.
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
		var err error
		if kind, err = keyfiles.Describe(inRoot(root, beside)); errors.Is(err, keyfiles.ErrNotKey) {
			return none // it only has the name of a key
		}
	default:
		return none
	}
	if file.Unread != "" && kind.RSAIdentity == "" {
		return none // it can be the key of the certificate that could not be read
	}
	for i, c := range file.Certificates {
		if !isOfKind(c, kind) || kind.RSAIdentity == "" && signedAnother(c, file.Certificates) {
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
// For an RSA key, whose public number is known, it says whether it is that very key.
func isOfKind(c *x509.Certificate, kind keyfiles.Key) bool {
	if kind.RSAIdentity != "" {
		return rsaIdentity(c) == kind.RSAIdentity
	}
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

// rsaIdentity is the keyfiles.Key.RSAIdentity of a certificate's private key, "" if it is not RSA.
func rsaIdentity(c *x509.Certificate) string {
	if public, isRSA := c.PublicKey.(*rsa.PublicKey); isRSA {
		return keyfiles.IdentityOf(public)
	}
	return ""
}

// loneKeys are RSA keys in files of their own, whose names say nothing of a certificate.
type loneKeys struct {
	identity     map[string]string // of the key in each file, by the file's path
	certificates map[string][]int  // where certificates with such a key are in the report's list, by identity
}

// showWithCertificates gives each certificate that has no private key yet the one that is its own,
// and takes that key out of the list of key files: it is judged by what its certificate is for.
// Without this, a key that decrypts files would be judged as one that only proves who somebody is.
func (l loneKeys) showWithCertificates(report *machinereport.Report) {
	report.KeyFiles = slices.DeleteFunc(report.KeyFiles, func(key certreport.KeyFile) bool {
		shown := false
		for _, at := range l.certificates[l.identity[key.Path]] {
			certificate := &report.CertificateFiles[at]
			if certificate.PrivateKey == "" {
				certificate.PrivateKey, certificate.KeyLocation, certificate.KeyProvider = key.Path, certreport.KeyInFile, key.Path
			}
			shown = shown || certificate.KeyProvider == key.Path
		}
		return shown
	})
}
