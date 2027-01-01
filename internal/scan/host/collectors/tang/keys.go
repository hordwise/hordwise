package tang

// Tang keeps each key in a file of its own, as a JSON Web Key (RFC 7517) with the secret part
// in it. Which key does what, from Tang's source (src/keys.c, versions 14 to 17):
//
//   - "ECMR": the disk's key comes from an elliptic-curve Diffie-Hellman exchange with it;
//   - "ML-KEM-512", "-768" and "-1024" (Tang 17, 2026-12-17): used together with an ECMR key,
//     by Clevis's "tang-pqc" method;
//   - "ES512" and the like: signs the list of keys that the server gives out.
//
// A name that starts with a dot is a key that has been replaced: it is not given out, and still
// unlocks the disks that were set up with it.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/tangreport"
	"github.com/hordwise/hordwise/internal/scan/host/rootfs"
)

// maxKeyFile is far more than a key needs: the largest, ML-KEM-1024, is about 2 KB.
const maxKeyFile = 1 << 16

// readKeys reads the keys in a folder: those in use, then those that were replaced.
func readKeys(root, folder string) ([]tangreport.Key, error) {
	entries, err := rootfs.ReadDir(root, folder)
	if err != nil {
		return nil, err
	}
	current, replaced := []tangreport.Key{}, []tangreport.Key{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".jwk") {
			continue
		}
		file := folder + "/" + entry.Name()
		key := readKey(root, file)
		key.File = file
		if key.Replaced = strings.HasPrefix(entry.Name(), "."); key.Replaced {
			replaced = append(replaced, key)
		} else {
			current = append(current, key)
		}
	}
	return append(current, replaced...), nil
}

// readKey reads the public part of one key.
func readKey(root, file string) tangreport.Key {
	data, err := rootfs.ReadFile(root, file, maxKeyFile)
	switch {
	case errors.Is(err, fs.ErrPermission):
		return tangreport.Key{NotRead: "only root may read it"}
	case err != nil:
		return tangreport.Key{NotRead: "could not be read: " + err.Error()}
	case data == nil:
		return tangreport.Key{NotRead: "too large to be a key"}
	}
	key := parseKey(data)
	clear(data) // the secret part was in it
	return key
}

// publicKey is the public part of a JSON Web Key. The members with the secret ("d", "priv") are
// left out on purpose: encoding/json passes over what has no field here.
type publicKey struct {
	Type       string   `json:"kty"`
	Algorithm  string   `json:"alg"`
	Curve      string   `json:"crv"`
	X          string   `json:"x"`
	Y          string   `json:"y"`
	Public     string   `json:"pub"`
	Operations []string `json:"key_ops"`
}

// curveBits are the curves that Tang's keys can have.
var curveBits = map[string]scalar.Bits{"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256}

// parseKey describes a key from its file. An error is given in words of our own, as the JSON
// reader's would quote what it found, which could be of the secret.
func parseKey(data []byte) tangreport.Key {
	var k publicKey
	if json.Unmarshal(data, &k) != nil {
		return tangreport.Key{NotRead: "not a JSON Web Key"}
	}
	switch k.Type {
	case "EC":
		bits := curveBits[k.Curve]
		if bits == 0 || k.X == "" || k.Y == "" {
			return tangreport.Key{NotRead: "an elliptic-curve key that is not complete, or has a curve that is not known here"}
		}
		key := tangreport.Key{Curve: k.Curve, Bits: bits, Thumbprint: thumbprint(
			struct {
				Curve string `json:"crv"`
				Type  string `json:"kty"`
				X     string `json:"x"`
				Y     string `json:"y"`
			}{k.Curve, k.Type, k.X, k.Y})}
		switch {
		case k.Algorithm == "ECMR", k.Algorithm == "" && slices.Contains(k.Operations, "deriveKey"):
			key.Algorithm, key.Purpose = "ECDH", tangreport.PurposeExchange
			return key
		case strings.HasPrefix(k.Algorithm, "ES"), k.Algorithm == "" && slices.Contains(k.Operations, "sign"):
			key.Algorithm, key.Purpose = "ECDSA", tangreport.PurposeSigning
			return key
		}
	case "AKP":
		switch k.Algorithm {
		case "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024":
			if k.Public == "" {
				return tangreport.Key{NotRead: "an ML-KEM key that is not complete"}
			}
			return tangreport.Key{Algorithm: k.Algorithm, Purpose: tangreport.PurposeExchange, Thumbprint: thumbprint(
				struct {
					Algorithm string `json:"alg"`
					Type      string `json:"kty"`
					Public    string `json:"pub"`
				}{k.Algorithm, k.Type, k.Public})}
		}
	}
	return tangreport.Key{NotRead: "a kind of key that is not known here"}
}

// thumbprint is the RFC 7638 name of a key: the SHA-256 of the members that make it, with no
// spaces and in the order of their names, which is that of the fields given.
func thumbprint(members any) string {
	text, err := json.Marshal(members)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(text)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
