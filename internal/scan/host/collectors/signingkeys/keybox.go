package signingkeys

// GnuPG's own file of public keys, pubring.kbx: a "keybox". The machine trusts none of these
// keys to sign software. They are read to learn what a user's private keys are for, which
// GnuPG does not write beside them (collectors/encryptionkeys).
//
// A keybox is a list of blobs (GnuPG's source, kbx/keybox-blob.c). Each starts with its length
// (four bytes), its type, its version and two bytes of flags. One of type 2 then has the place
// and the length of an OpenPGP key inside it, four bytes each. Tried with files that
// GnuPG 2.2.40, 2.4 and 2.5 wrote (2027-01-01).

import (
	"encoding/binary"
	"math"
)

const (
	keyboxOpenPGP = 2  // the type of a blob with an OpenPGP key; others have X.509 certificates
	keyboxHeader  = 16 // the part of a blob that is read here
)

// PublicKeys reads every key in a file of public keys that GnuPG keeps, a keybox or the older
// pubring.gpg, with the subkeys that only encrypt. What cannot be read is passed over.
func PublicKeys(data []byte) []OpenPGPKey {
	if len(data) < 12 || string(data[8:12]) != "KBXf" {
		keys, _ := readAllPackets(data)
		return keys
	}
	keys := []OpenPGPKey{}
	for len(data) >= keyboxHeader {
		length := binary.BigEndian.Uint32(data)
		if length < 5 || uint64(length) > uint64(len(data)) {
			break // damaged
		}
		blob := data[:length]
		data = data[length:]
		if blob[4] != keyboxOpenPGP || len(blob) < keyboxHeader {
			continue
		}
		start, size := binary.BigEndian.Uint32(blob[8:]), binary.BigEndian.Uint32(blob[12:])
		if start > math.MaxInt32 || size > math.MaxInt32 || int64(start)+int64(size) > int64(len(blob)) {
			continue
		}
		found, _ := readAllPackets(blob[start : start+size])
		keys = append(keys, found...)
	}
	return keys
}
