package encryptionkeys

// The keys that open the disks of Macs for an organisation (FileVault's recovery keys). There are two:
//
//   - An escrowed one. Each Mac has a recovery key of its own. If device management says so, macOS
//     encrypts it with the organisation's certificate and keeps the result in
//     /var/db/FileVaultPRK.dat, for the management server to collect. Whoever copies that and can
//     break the certificate's key has the recovery key. Apple documents it as a CMS envelope
//     (RFC 5652); a real one has not been seen. Envelopes of macOS's "security cms" were (26.7).
//   - The organisation's own, one RSA key for all its Macs. The certificate is in
//     /Library/Keychains/FileVaultMaster.keychain. Apple no longer recommends it, and Macs with
//     Apple silicon do not support it.
//
// The encrypted recovery key is passed over and never read, and no name is kept from the certificate.

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"io/fs"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/scan/host/keychain"
	"github.com/hordwise/hordwise/internal/scan/host/regularfile"
)

const (
	escrowedRecoveryKey = "/var/db/FileVaultPRK.dat"
	recoveryKeychain    = "/Library/Keychains/FileVaultMaster.keychain"
)

var (
	// errForm means that a file is not in a form that is known here.
	errForm = errors.New("it is not in a form that Hordwise knows")
	// errOtherKey means that an envelope is encrypted to something else than an RSA key.
	errOtherKey = errors.New("it is encrypted with a kind of key that Hordwise does not know")
)

// readFileVault lists the recovery keys that are on this Mac. One that could not be read is listed
// with the reason.
func readFileVault(root string) []encryptionkeyreport.Key {
	keys := []encryptionkeyreport.Key{}
	for _, place := range []struct {
		file, use string
		describe  func(io.ReaderAt) (public certinfo.PublicKeyReport, publicOnly bool, err error)
	}{
		{escrowedRecoveryKey, encryptionkeyreport.UseDiskRecovery, describeEnvelope},
		{recoveryKeychain, encryptionkeyreport.UseDiskRecoveryOrganisation, describeRecoveryKeychain},
	} {
		key := keyIn(place.file, encryptionkeyreport.ProgramFileVault)
		file, err := regularfile.Open(inRoot(root, place.file))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			key.PublicOnly, key.NotRead = true, whyNotOpened(err)
			keys = append(keys, key)
			continue
		}
		public, publicOnly, err := place.describe(file)
		file.Close()
		key.PublicOnly = publicOnly
		if err != nil {
			key.NotRead = err.Error()
		} else {
			setPublicKey(&key, public)
			key.Use = place.use
		}
		keys = append(keys, key)
	}
	return keys
}

// describeRecoveryKeychain describes the organisation's key from its certificate. The private half
// should be kept elsewhere, but can be in the keychain too.
func describeRecoveryKeychain(file io.ReaderAt) (certinfo.PublicKeyReport, bool, error) {
	contents, err := keychain.Read(file)
	if err != nil {
		return certinfo.PublicKeyReport{}, true, err
	}
	for _, der := range contents.Certificates {
		if certificate, err := x509.ParseCertificate(der); err == nil {
			return certinfo.DescribePublicKey(certificate), !contents.HasPrivateKey, nil
		}
	}
	return certinfo.PublicKeyReport{}, !contents.HasPrivateKey, errors.New("there is no certificate in it")
}

// describeEnvelope describes the key that a CMS envelope is encrypted to. An envelope names the
// algorithm, and what RSA encrypts is as long as its key:
//
//	SEQUENCE { envelopedData, [0] { SEQUENCE { version, [0] originator (optional),
//	    SET { SEQUENCE { version, certificate's issuer and number, SEQUENCE { algorithm }, encrypted key } }, ... } } }
func describeEnvelope(file io.ReaderAt) (certinfo.PublicKeyReport, bool, error) {
	unknown := certinfo.PublicKeyReport{}
	r := &berReader{file: file}
	content := r.children(r.element(0), 2)
	if r.err != nil || content[0].tag != tagObject || r.object(content[0]) != "1.2.840.113549.1.7.3" || content[1].tag != tagContext0 {
		return unknown, true, errForm
	}
	parts := r.children(r.children(content[1], 1)[0], 3)
	recipients := parts[1]
	if recipients.tag == tagContext0 {
		recipients = parts[2]
	}
	if r.err != nil || recipients.tag != tagSet {
		return unknown, true, errForm
	}
	recipient := r.children(recipients, 1)[0]
	if r.err != nil {
		return unknown, true, errForm
	}
	if recipient.tag != tagSequence {
		return unknown, true, errOtherKey // such as key agreement with an elliptic curve
	}
	fields := r.children(recipient, 4)
	algorithm := r.object(r.children(fields[2], 1)[0])
	if r.err != nil || fields[3].tag != tagOctets || fields[3].length < 0 {
		return unknown, true, errForm
	}
	// RSA, with its older padding or with OAEP.
	if length := fields[3].length; algorithm != "1.2.840.113549.1.1.1" && algorithm != "1.2.840.113549.1.1.7" || length < 64 || length > 2048 {
		return unknown, true, errOtherKey
	}
	return certinfo.PublicKeyReport{Algorithm: "RSA", Bits: scalar.Bits(fields[3].length * 8)}, true, nil
}

// The tags of the elements that an envelope is made of.
const (
	tagOctets   = 0x04
	tagObject   = 0x06
	tagSequence = 0x30
	tagSet      = 0x31
	tagContext0 = 0xa0
)

// berElement is one element of a file in ASN.1's basic encoding (BER).
type berElement struct {
	tag    byte
	at     int64 // where its content starts
	length int64 // of its content, or -1 if an end mark ends it
}

// berReader reads the structure of such a file, and no content that is not asked for. Go's own reader
// takes only the strict form (DER), while macOS writes elements whose length is not given. It
// remembers the first fault.
type berReader struct {
	file io.ReaderAt
	read int // elements read until now
	err  error
}

const (
	// maxElements is far more than the start of an envelope has.
	maxElements = 2000
	maxNesting  = 32
)

// element reads the tag and the length of the element at a place.
func (r *berReader) element(at int64) berElement {
	if r.read++; r.read > maxElements {
		r.err = errForm
	}
	start := make([]byte, 2)
	if r.err != nil || !r.fill(start, at) {
		return berElement{}
	}
	e := berElement{tag: start[0], at: at + 2, length: int64(start[1])}
	if e.tag&0x1f == 0x1f { // a tag of more than one byte, which no envelope needs
		r.err = errForm
		return berElement{}
	}
	if start[1] < 0x80 {
		return e
	}
	if start[1] == 0x80 {
		e.length = -1
		return e
	}
	digits := make([]byte, start[1]&0x7f)
	if len(digits) > 4 {
		r.err = errForm
		return berElement{}
	}
	if !r.fill(digits, e.at) {
		return berElement{}
	}
	e.at, e.length = e.at+int64(len(digits)), 0
	for _, digit := range digits {
		e.length = e.length<<8 | int64(digit)
	}
	return e
}

func (r *berReader) fill(data []byte, at int64) bool {
	if _, err := r.file.ReadAt(data, at); err != nil {
		r.err = errForm
		return false
	}
	return true
}

// end gives the place after an element. One without a length ends after its last child.
func (r *berReader) end(e berElement, nesting int) int64 {
	if e.length >= 0 {
		return e.at + e.length
	}
	at := e.at
	for r.err == nil {
		if nesting > maxNesting {
			r.err = errForm
			break
		}
		child := r.element(at)
		at = r.end(child, nesting+1)
		if child.tag == 0 { // the end mark
			break
		}
	}
	return at
}

// children gives the first elements inside another: always as many as asked for, with empty ones in
// place of those that are not there.
func (r *berReader) children(parent berElement, count int) []berElement {
	found := make([]berElement, count)
	if r.err == nil && parent.tag&0x20 == 0 { // it cannot have any
		r.err = errForm
	}
	at := parent.at
	for i := 0; i < count && r.err == nil; i++ {
		if parent.length >= 0 && at >= parent.at+parent.length {
			break
		}
		child := r.element(at)
		if r.err != nil || parent.length < 0 && child.tag == 0 {
			break
		}
		found[i] = child
		if i+1 < count {
			at = r.end(child, 0)
		}
	}
	return found
}

// object reads the name of an algorithm or of a kind of content.
func (r *berReader) object(e berElement) string {
	if r.err != nil || e.tag != tagObject || e.length < 1 || e.length > 32 {
		r.err = errForm
		return ""
	}
	der := make([]byte, 2+e.length)
	der[0], der[1] = tagObject, byte(e.length)
	if !r.fill(der[2:], e.at) {
		return ""
	}
	var name asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(der, &name); err != nil {
		r.err = errForm
		return ""
	}
	return name.String()
}
