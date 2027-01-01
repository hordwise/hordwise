package encryptionkeys

// The certificates that Windows' users open files and messages with: those for the Encrypting
// File System (EFS), encrypted email (S/MIME), and documents encrypted with PowerShell (CMS).
//
// Windows keeps a user's Personal store in files, not in the registry as it keeps the machine's:
//
//	C:\Users\NAME\AppData\Roaming\Microsoft\SystemCertificates\My\Certificates\THUMBPRINT
//
// Each holds the certificate and its properties, in the form that the registry has them in
// (certread.BlobProperties). The private key is elsewhere, and is not looked for: the properties
// say that there is one. Seen on Windows Server 2028 (2027-01-01).
//
// A certificate that only signs, or proves who somebody is, is left out, and no name or email
// address is kept of the others.

import (
	"crypto/x509"
	"errors"
	"io"
	"path/filepath"
	"strings"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/scan/host/certread"
	"github.com/hordwise/hordwise/internal/scan/host/regularfile"
)

// personalStore is the end of the folder that has a user's own certificates.
var personalStore = []string{"Microsoft", "SystemCertificates", "My", "Certificates"}

// maxStoreFile is far more than a certificate and its properties need.
const maxStoreFile = 1 << 20

// isWindowsCertificate says whether a file is a certificate in a user's Personal store: its name
// is the SHA-1 thumbprint.
func isWindowsCertificate(path string) bool {
	path = filepath.ToSlash(path)
	slash := strings.LastIndexByte(path, '/')
	return slash > 0 && len(path)-slash-1 == 40 && strings.Trim(path[slash+1:], "0123456789abcdefABCDEF") == "" &&
		hasName(path[:slash], personalStore...)
}

// readWindowsCertificate reads one file of a Personal store. There is no key if the certificate
// does not protect data, or if its private key is not this user's, as with a certificate that
// somebody sent them.
func readWindowsCertificate(root, file string) ([]encryptionkeyreport.Key, error) {
	opened, err := regularfile.Open(inRoot(root, file))
	if err != nil {
		return nil, err
	}
	defer opened.Close()
	data, err := io.ReadAll(io.LimitReader(opened, maxStoreFile))
	if err != nil {
		return nil, err
	}
	key, err := parseWindowsCertificate(data)
	if err != nil || key == nil {
		return nil, err
	}
	found := keyIn(file, key.Program)
	found.Use, found.Algorithm, found.Bits, found.Curve, found.NotRead = key.Use, key.Algorithm, key.Bits, key.Curve, key.NotRead
	return []encryptionkeyreport.Key{found}, nil
}

// parseWindowsCertificate describes the key of a certificate that protects data, or gives nil for
// any other.
func parseWindowsCertificate(data []byte) (*encryptionkeyreport.Key, error) {
	properties := certread.BlobProperties(data)
	der := properties[certread.PropCertificate]
	if der == nil {
		return nil, errors.New("there is no certificate in it")
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	uses := certread.DataUses(certificate)
	if len(uses) == 0 || len(properties[certread.PropKeyProviderInfo]) == 0 {
		return nil, nil
	}
	key := &encryptionkeyreport.Key{Program: encryptionkeyreport.ProgramWindows + " " + strings.Join(uses, ", ")}
	public := certinfo.DescribePublicKey(certificate)
	if strings.HasPrefix(public.Algorithm, "unknown") {
		key.NotRead = "it is a kind of key that Hordwise does not know"
		return key, nil
	}
	setPublicKey(key, public)
	key.Use = encryptionkeyreport.UseEncryption
	return key, nil
}

// setPublicKey sets what kind of key it is, from its public half.
func setPublicKey(key *encryptionkeyreport.Key, public certinfo.PublicKeyReport) {
	if public.Algorithm == "ECDSA" { // Go's name for a key on such a curve, whatever its use
		key.Algorithm, key.Curve = "ECDH", public.Curve
		return
	}
	key.Algorithm, key.Bits, key.Curve = public.Algorithm, public.Bits, public.Curve
}
