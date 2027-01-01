package encryptionkeys

// GnuPG keeps each private key in a file of its own, private-keys-v1.d/KEYGRIP.key, as a list in
// brackets (an "S-expression"; GnuPG's source, agent/keyformat.txt). The public part comes first:
//
//	Created: 20270101T141525
//	Key: (protected-private-key (ecc (curve Curve25519)(flags djb-tweak)(q #40247B...#)
//	 (protected openpgp-s2k3-ocb-aes ...
//
// A long value goes on in the next line, after one space, and the break can be inside a word
// ("(prote" and "cted"): see unfolded.
//
// "private-key" has no password, and "shadowed-private-key" is on a smart card: what it protects
// can be copied all the same. Up to GnuPG 2.2 the file could be the list alone, with the length
// before each word instead of spaces: "(21:protected-private-key(3:rsa(1:n257:...". Tried
// with keys from GnuPG 2.2.40, 2.4 and 2.5 (2027-01-01), but not with a smart card's, nor with
// the older form, which was made from the newer.
//
// A file does not always say what its key is for. Curve25519 can only encrypt, and Ed25519 only
// sign, but RSA and the other curves can do either. GnuPG's file of public keys says which, if it
// is a keybox or the older pubring.gpg. Newer versions can keep them in a database instead
// (public-keys.d/pubring.db), which is not read.
//
// A post-quantum key is two files that name each other ("Link: KEYGRIP"): an ML-KEM key, which
// GnuPG calls Kyber, and the classical key it is used with.

import (
	"bytes"
	"errors"
	"io"
	"math/big"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/signingkeys"
	"github.com/hordwise/hordwise/internal/scan/host/regularfile"
)

// gnupgFolder is the folder of private keys, in the user's GnuPG folder (~/.gnupg, or
// %APPDATA%\gnupg on Windows).
const gnupgFolder = "private-keys-v1.d"

// isGnuPGKey says whether a file is one of GnuPG's private keys, by its name and folder.
func isGnuPGKey(path string) bool {
	name := filepath.Base(filepath.ToSlash(path))
	return strings.EqualFold(filepath.Ext(name), ".key") && hasName(path, gnupgFolder, name)
}

// gnupgKey is one private key, as its file says it.
type gnupgKey struct {
	// algorithm is "RSA", "Elgamal", "ML-KEM-768"..., a curve that can only encrypt ("X25519"),
	// "signing" for a key that can only sign, or "EC" for another curve.
	algorithm string
	bits      int
	curve     string // for "EC"
	public    []byte // RSA's modulus or the curve's point, without zeros in front
	link      string // the keygrip of the key it is used with
}

// onlySigns is the algorithm of a key that protects no data.
const onlySigns = "signing"

// errNotUnderstood is the error for a file that is not such a key, in words for the report. It
// holds nothing of the file's.
var errNotUnderstood = errors.New("it is not in a form that Hordwise knows")

// readGnuPG reads the private keys in a folder, and gives those that may open encrypted data.
func readGnuPG(root, folder string, files []string) []encryptionkeyreport.Key {
	slices.Sort(files)
	read, byGrip := map[string]gnupgKey{}, map[string]gnupgKey{}
	entries := []encryptionkeyreport.Key{}
	unread := map[string]string{}
	for _, file := range files {
		key, err := readGnuPGKey(inRoot(root, file))
		if err != nil {
			unread[file] = err.Error()
			continue
		}
		read[file], byGrip[keygripOf(file)] = key, key
	}
	partnerOf := partners(byGrip)
	uses := gnupgUses(root, filepath.Dir(folder), byGrip)

	for _, file := range files {
		entry := keyIn(file, encryptionkeyreport.ProgramGnuPG)
		entry.Keygrip = keygripOf(file)
		if why := unread[file]; why != "" {
			entry.NotRead = why
			entries = append(entries, entry)
			continue
		}
		key := read[file]
		partner, linked := byGrip[partnerOf[entry.Keygrip]]
		if linked && !key.isMLKEM() || key.algorithm == onlySigns {
			continue // listed with the ML-KEM key, or it protects no data
		}
		entry.Use = encryptionkeyreport.UseEncryption
		entry.Algorithm, entry.Bits, entry.Curve = key.algorithm, scalar.Bits(key.bits), key.curve
		if linked {
			entry.Algorithm += "+" + partner.name()
		}
		if key.algorithm == "EC" {
			entry.Algorithm = "ECDH" // what it is if it encrypts
		}
		if key.algorithm == "EC" || key.algorithm == "RSA" {
			encrypts, known := uses[string(key.public)]
			if known && !encrypts {
				continue
			}
			if !known {
				entry.Use = encryptionkeyreport.UseNotKnown
			}
		}
		entries = append(entries, entry)
	}
	return entries
}

// keygripOf gives the identifier that a key's file is named after.
func keygripOf(file string) string {
	name := filepath.Base(filepath.ToSlash(file))
	return strings.ToUpper(strings.TrimSuffix(name, filepath.Ext(name)))
}

func (k gnupgKey) isMLKEM() bool { return strings.HasPrefix(k.algorithm, "ML-KEM-") }

// name is the classical key's part of a post-quantum key's name.
func (k gnupgKey) name() string {
	if k.curve != "" {
		return k.curve
	}
	return k.algorithm
}

// partners pairs each ML-KEM key with the classical key it is used with, by their keygrips and
// in both directions. Either file may be the one that names the other.
func partners(keys map[string]gnupgKey) map[string]string {
	pairs := map[string]string{}
	for grip, key := range keys {
		other, found := keys[key.link]
		if found && key.isMLKEM() != other.isMLKEM() {
			pairs[grip], pairs[key.link] = key.link, grip
		}
	}
	return pairs
}

// gnupgUses says whether each public key that GnuPG knows may encrypt, by its public number. It
// gives nothing if no key here needs it, or GnuPG keeps them in a database.
func gnupgUses(root, home string, keys map[string]gnupgKey) map[string]bool {
	uses := map[string]bool{}
	needed := false
	for _, key := range keys {
		needed = needed || key.algorithm == "EC" || key.algorithm == "RSA"
	}
	if !needed {
		return uses
	}
	for _, name := range []string{"pubring.kbx", "pubring.gpg"} {
		data, err := regularfile.Read(inRoot(root, filepath.Join(home, name)))
		if err != nil {
			continue
		}
		for _, key := range signingkeys.PublicKeys(data) {
			if number := string(bytes.TrimLeft(key.Public, "\x00")); number != "" {
				uses[number] = uses[number] || key.CanEncrypt // one key can have two entries
			}
		}
	}
	return uses
}

// readGnuPGKey reads the public part of a private key file.
func readGnuPGKey(path string) (gnupgKey, error) {
	data, closer, err := openSlowly(path)
	if err != nil {
		return gnupgKey{}, errors.New(whyNotOpened(err))
	}
	defer closer.Close()
	return parseGnuPG(data)
}

// maxHeaders is a limit on the lines before the key.
const maxHeaders = 100

// parseGnuPG reads a private key file as far as its public part goes.
func parseGnuPG(data io.ByteReader) (gnupgKey, error) {
	first, err := data.ReadByte()
	if err != nil {
		return gnupgKey{}, errNotUnderstood
	}
	if first == '(' {
		return parseKeyList(&listReader{data: data})
	}
	link := ""
	line := string(rune(first))
	for range maxHeaders {
		name, err := readUntil(data, line, ":\n")
		if err != nil {
			break
		}
		line = ""
		if strings.HasSuffix(name, "\n") { // a blank line, a comment or the rest of a value
			continue
		}
		if strings.EqualFold(name, "Key:") {
			list := &listReader{data: &unfolded{data: data}}
			if list.next() != "(" {
				break
			}
			key, err := parseKeyList(list)
			key.link = link
			return key, err
		}
		if !strings.EqualFold(name, "Link:") { // a label can be somebody's name: it is dropped
			if skipLine(data) != nil {
				break
			}
			continue
		}
		value, err := readUntil(data, "", "\n")
		if err != nil {
			break
		}
		link = strings.ToUpper(strings.TrimSpace(value))
	}
	return gnupgKey{}, errNotUnderstood
}

// maxWord is a limit for a name or value in a key: the largest is an RSA modulus. A 16384-bit
// one has 4096 digits.
const maxWord = 8192

// readUntil reads up to and with one of the characters in ends, after what was read already.
func readUntil(data io.ByteReader, read, ends string) (string, error) {
	text := []byte(read)
	for len(text) < maxWord {
		c, err := data.ReadByte()
		if err != nil {
			return "", err
		}
		text = append(text, c)
		if strings.IndexByte(ends, c) >= 0 {
			return string(text), nil
		}
	}
	return "", errNotUnderstood
}

// kyber are GnuPG's names for the sizes of ML-KEM.
var kyber = map[string]string{"kyber512": "ML-KEM-512", "kyber768": "ML-KEM-768", "kyber1024": "ML-KEM-1024"}

// parseKeyList reads the list after its first bracket, and stops at the first thing that is not
// known to be public, as the secret may follow.
func parseKeyList(list *listReader) (gnupgKey, error) {
	switch list.next() {
	case "private-key", "protected-private-key", "shadowed-private-key":
	default:
		return gnupgKey{}, errNotUnderstood
	}
	if list.next() != "(" {
		return gnupgKey{}, errNotUnderstood
	}
	algorithm := list.next()
	switch algorithm {
	case "rsa":
		return numberKey(list, "RSA", "n")
	case "elg":
		return numberKey(list, "Elgamal", "p")
	case "dsa":
		return gnupgKey{algorithm: onlySigns}, nil
	case "ecc":
		return curveKey(list)
	}
	if name := kyber[algorithm]; name != "" {
		return gnupgKey{algorithm: name}, nil
	}
	return gnupgKey{}, errNotUnderstood
}

// numberKey reads a key whose first value, with this name, is a public number that gives its size.
func numberKey(list *listReader, algorithm, name string) (gnupgKey, error) {
	if list.next() != "(" || list.next() != name {
		return gnupgKey{}, errNotUnderstood
	}
	number := strings.TrimLeft(list.next(), "\x00")
	if list.failed || number == "" {
		return gnupgKey{}, errNotUnderstood
	}
	return gnupgKey{algorithm: algorithm, bits: new(big.Int).SetBytes([]byte(number)).BitLen(), public: []byte(number)}, nil
}

// curves are libgcrypt's names for the curves that keys can have, and the names used here.
var curves = map[string]string{
	"Curve25519": "X25519", "cv25519": "X25519", "X448": "X448", "cv448": "X448",
	"Ed25519": onlySigns, "Ed448": onlySigns,
	"NIST P-256": "P-256", "NIST P-384": "P-384", "NIST P-521": "P-521", "secp256k1": "secp256k1",
	"brainpoolP256r1": "brainpoolP256r1", "brainpoolP384r1": "brainpoolP384r1", "brainpoolP512r1": "brainpoolP512r1",
}

// curveKey reads an elliptic curve key: its curve, perhaps flags, and its public point.
func curveKey(list *listReader) (gnupgKey, error) {
	if list.next() != "(" || list.next() != "curve" {
		return gnupgKey{}, errNotUnderstood
	}
	curve := curves[list.next()]
	if list.failed || curve == "" {
		return gnupgKey{}, errors.New("its elliptic curve is not one that Hordwise knows")
	}
	if curve == onlySigns || curve == "X25519" || curve == "X448" {
		return gnupgKey{algorithm: curve}, nil
	}
	key := gnupgKey{algorithm: "EC", curve: curve}
	if list.next() != ")" || list.next() != "(" {
		return key, nil
	}
	name := list.next()
	if name == "flags" {
		for word := list.next(); word != ")"; word = list.next() {
			if list.failed {
				return key, nil
			}
		}
		if list.next() != "(" {
			return key, nil
		}
		name = list.next()
	}
	if name == "q" { // anything else may be the secret
		key.public = []byte(strings.TrimLeft(list.next(), "\x00"))
	}
	return key, nil
}
