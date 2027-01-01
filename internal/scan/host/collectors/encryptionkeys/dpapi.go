package encryptionkeys

// The key of a Windows domain that opens what Windows has saved for its users. Windows encrypts
// users' passwords and private keys with DPAPI, whose master keys are files in the profile:
//
//	C:\Users\NAME\AppData\Roaming\Microsoft\Protect\SID\GUID
//
// The password of the user opens a master key. In a domain, the file has a second copy of it that
// is encrypted to the domain's RSA key, for when the password is lost. Whoever copies a profile
// and can break that key opens everything that the user saved. The domain has one such key, which
// Windows does not replace. A copy of its public half is beside the master keys, in a file named
// after the domain: BK-NAME.
//
// Only lengths and the identifier of the domain's key are read from a master key's file, never the
// encrypted keys. Each key of a domain is listed once, however many users' files name it. Seen on
// Windows Server 2028 (2027-01-01); the form of the domain's copy is in Microsoft's [MS-BKRP].

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/scan/host/regularfile"
)

// domainKeyPrefix starts the name of the file with the domain's public key.
const domainKeyPrefix = "BK-"

// errLayout means that a file is not laid out as Hordwise knows it.
var errLayout = errors.New("it is not laid out as expected")

// splitProtected gives the folder and the name of a file that is in a user's folder of master
// keys, which is named after the user's security identifier (SID). ok is false for any other.
func splitProtected(path string) (folder, name string, ok bool) {
	parts := strings.Split(filepath.ToSlash(path), "/")
	n := len(parts)
	if n < 4 || !strings.HasPrefix(strings.ToUpper(parts[n-2]), "S-1-") ||
		!strings.EqualFold(parts[n-3], "Protect") || !strings.EqualFold(parts[n-4], "Microsoft") {
		return "", "", false
	}
	return strings.Join(parts[:n-1], "/"), parts[n-1], true
}

// isDomainKey says whether a file is a user's copy of the domain's public key.
func isDomainKey(path string) bool {
	_, name, ok := splitProtected(path)
	return ok && len(name) > len(domainKeyPrefix) && strings.EqualFold(name[:len(domainKeyPrefix)], domainKeyPrefix)
}

// isMasterKey says whether a file is a user's master key: its name is a GUID.
func isMasterKey(path string) bool {
	_, name, ok := splitProtected(path)
	if !ok || len(name) != 36 {
		return false
	}
	for i, c := range name {
		if dash := i == 8 || i == 13 || i == 18 || i == 23; dash != (c == '-') || !dash && !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

// domainKeyID identifies a domain's key: a GUID, as Windows stores it in a file.
type domainKeyID [16]byte

// readDPAPI lists the domain keys that the files name, each once. It gives the faults by file.
func readDPAPI(root string, files []string) (keys []encryptionkeyreport.Key, faults map[string]error) {
	faults = map[string]error{}
	listed := map[domainKeyID]bool{}
	domains := map[string]string{} // by the folder of master keys
	add := func(id domainKeyID, file, domain string, public certinfo.PublicKeyReport) {
		if listed[id] {
			return
		}
		listed[id] = true
		key := encryptionkeyreport.Key{File: file, Owner: strings.TrimSpace("domain " + domain), Program: encryptionkeyreport.ProgramDPAPI,
			Use: encryptionkeyreport.UseSavedSecrets, PublicOnly: true}
		setPublicKey(&key, public)
		keys = append(keys, key)
	}
	files = slices.Sorted(slices.Values(files))
	// The public keys come first, as they say more than the master keys do.
	for _, file := range files {
		if !isDomainKey(file) {
			continue
		}
		folder, name, _ := splitProtected(file)
		domains[folder] = name[len(domainKeyPrefix):]
		data, err := regularfile.ReadLimit(inRoot(root, file), maxKeyFile)
		if err == nil {
			var id domainKeyID
			var public certinfo.PublicKeyReport
			if id, public, err = parseDomainKey(data); err == nil {
				add(id, file, domains[folder], public)
			}
		}
		if err != nil {
			faults[file] = err
		}
	}
	// A master key can name an earlier key of the domain, or its public key may not be there.
	for _, file := range files {
		if !isMasterKey(file) {
			continue
		}
		id, bits, err := readMasterKey(inRoot(root, file))
		if err != nil {
			faults[file] = err
		} else if bits > 0 {
			folder, _, _ := splitProtected(file)
			add(id, file, domains[folder], certinfo.PublicKeyReport{Algorithm: "RSA", Bits: scalar.Bits(bits)})
		}
	}
	return keys, faults
}

// parseDomainKey reads a copy of the domain's public key. The file starts with four numbers of four
// bytes: a version, the length of the certificate, one that is not known, and the length of what is between
// these numbers and the certificate.
func parseDomainKey(data []byte) (domainKeyID, certinfo.PublicKeyReport, error) {
	const numbers = 16
	if len(data) < numbers {
		return domainKeyID{}, certinfo.PublicKeyReport{}, errLayout
	}
	length, between := uint64(binary.LittleEndian.Uint32(data[4:])), uint64(binary.LittleEndian.Uint32(data[12:]))
	start := numbers + between
	if start+length > uint64(len(data)) {
		return domainKeyID{}, certinfo.PublicKeyReport{}, errLayout
	}
	return parseDomainCertificate(data[start : start+length])
}

// domainCertificate is the start of a certificate, as far as its key. Go's own reader refuses the
// domain's: Windows writes the name in a form that the standard does not allow, and the serial
// number can be negative.
type domainCertificate struct {
	ToBeSigned struct {
		Version   int `asn1:"explicit,tag:0"`
		Serial    asn1.RawValue
		Signature asn1.RawValue
		Issuer    asn1.RawValue
		Validity  asn1.RawValue
		Subject   asn1.RawValue
		PublicKey asn1.RawValue
	}
}

// parseDomainCertificate gives the key of the domain's certificate, and its identifier: that is the
// serial number, with its bytes in the opposite order.
func parseDomainCertificate(der []byte) (domainKeyID, certinfo.PublicKeyReport, error) {
	var certificate domainCertificate
	if _, err := asn1.Unmarshal(der, &certificate); err != nil {
		return domainKeyID{}, certinfo.PublicKeyReport{}, err
	}
	var id domainKeyID
	serial := certificate.ToBeSigned.Serial
	// A number whose first bit is 1 can have a zero before it, and one that starts with zeros is shorter.
	digits := bytes.TrimLeft(serial.Bytes, "\x00")
	if serial.Tag != asn1.TagInteger || len(digits) > len(id) {
		return domainKeyID{}, certinfo.PublicKeyReport{}, errLayout
	}
	copy(id[len(id)-len(digits):], digits)
	slices.Reverse(id[:])
	key, err := x509.ParsePKIXPublicKey(certificate.ToBeSigned.PublicKey.FullBytes)
	if err != nil {
		return domainKeyID{}, certinfo.PublicKeyReport{}, err
	}
	public, isRSA := key.(*rsa.PublicKey)
	if !isRSA {
		return domainKeyID{}, certinfo.PublicKeyReport{}, errors.New("it is a kind of key that Hordwise does not know")
	}
	return id, certinfo.DescribePublicKey(&x509.Certificate{PublicKey: public}), nil
}

// readMasterKey gives the domain key that a master key is encrypted to, and its size. The size is 0
// if there is none, as for a user who is not in a domain.
func readMasterKey(path string) (domainKeyID, int, error) {
	file, err := regularfile.Open(path)
	if err != nil {
		return domainKeyID{}, 0, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return domainKeyID{}, 0, err
	}
	return parseMasterKey(file, info.Size())
}

// parseMasterKey reads the lengths in a master key's file, and the start of the domain's copy. It
// passes over the encrypted keys without reading them.
//
// The file has a header, whose last four numbers (of eight bytes) are the lengths of the parts that
// follow: the master key, a local backup, the history of passwords, and the domain's copy.
func parseMasterKey(file io.ReaderAt, size int64) (domainKeyID, int, error) {
	const headerLength, lengthsAt = 128, 96
	header := make([]byte, headerLength)
	if _, err := file.ReadAt(header[lengthsAt:], lengthsAt); err != nil {
		return domainKeyID{}, 0, errLayout
	}
	start, domain := int64(headerLength), int64(0)
	for at := lengthsAt; at < headerLength; at += 8 {
		length := binary.LittleEndian.Uint64(header[at:])
		if length > uint64(size) {
			return domainKeyID{}, 0, errLayout
		}
		start += domain // the part before this one
		domain = int64(length)
	}
	if start+domain != size {
		return domainKeyID{}, 0, errLayout
	}
	if domain == 0 {
		return domainKeyID{}, 0, nil
	}

	// The domain's copy starts with a version, the lengths of its two parts, and the key's identifier.
	copied := make([]byte, 28)
	if domain < int64(len(copied)) {
		return domainKeyID{}, 0, errLayout
	}
	if _, err := file.ReadAt(copied, start); err != nil {
		return domainKeyID{}, 0, errLayout
	}
	version, encrypted, check := binary.LittleEndian.Uint32(copied), binary.LittleEndian.Uint32(copied[4:]), binary.LittleEndian.Uint32(copied[8:])
	if version != 2 && version != 3 {
		return domainKeyID{}, 0, nil // version 1, of Windows 2000, is encrypted with a symmetric key
	}
	// What RSA encrypts is as long as its key.
	if int64(len(copied))+int64(encrypted)+int64(check) != domain || encrypted < 64 || encrypted > 2048 {
		return domainKeyID{}, 0, errLayout
	}
	return domainKeyID(copied[12:28]), int(encrypted) * 8, nil
}
