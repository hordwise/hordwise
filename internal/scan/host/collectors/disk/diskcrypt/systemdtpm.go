package diskcrypt

// How systemd uses a TPM 2.0 to unlock a LUKS2 volume: its "systemd-tpm2" token, as
// systemd-cryptenroll writes it. Seen with systemd 257 (2027-01-01).
//
// The token has a "blob", which the TPM turns back into the key. Usually the TPM made it itself, and
// protected it with a symmetric key that never leaves the chip. With --tpm2-device-key the TPM was not
// there: systemd made the blob, and encrypted what protects it to the TPM's public key. Whoever can
// break that key opens the blob without the TPM, and the token has the public key too. No PIN or
// state of the machine stops that, as only the TPM asks for them.
//
// A blob is two or three parts, each with its length in two bytes before it: the private part, the
// public part and, only if it was made without the TPM, the encrypted seed. Only the lengths are used.

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
)

// tpmBlobs are the blobs of a token: one text, or a list of them, which are all needed.
type tpmBlobs []string

// UnmarshalJSON takes both forms. Any other is kept as a blob that cannot be read: it must not make
// the whole header unreadable.
func (b *tpmBlobs) UnmarshalJSON(data []byte) error {
	one, list := "", []string{}
	switch {
	case json.Unmarshal(data, &one) == nil:
		*b = tpmBlobs{one}
	case json.Unmarshal(data, &list) == nil:
		*b = list
	default:
		*b = tpmBlobs{""}
	}
	return nil
}

// systemdTPMMethod describes the unlock method of a token with these blobs.
func systemdTPMMethod(blobs tpmBlobs) Method {
	found := Method{Type: MethodTPM}
	for _, blob := range blobs {
		seed, err := tpmSeed(blob)
		if err != nil {
			return Method{Type: MethodTPM, Detail: "systemd, settings not understood", Unknown: true}
		}
		if seed == nil {
			return Method{Type: MethodTPM} // every blob is needed, and this one cannot be opened by breaking a public key
		}
		found = Method{Type: MethodTPMPublicKey, PublicKey: true, Primitive: seedKey(seed)}
		if found.Primitive != "" {
			found.Detail = found.Primitive
		}
	}
	return found
}

// tpmSeed gives the encrypted seed of a blob, or nil if it has none.
func tpmSeed(blob string) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return nil, err
	}
	parts := [][]byte{}
	for len(parts) < 3 && len(data) > 0 {
		if len(data) < 2 || len(data)-2 < int(binary.BigEndian.Uint16(data)) {
			return nil, fmt.Errorf("part %d is cut short", len(parts)+1)
		}
		end := 2 + int(binary.BigEndian.Uint16(data))
		parts, data = append(parts, data[2:end]), data[end:]
	}
	if len(parts) < 2 {
		return nil, fmt.Errorf("it has %d parts", len(parts))
	}
	if len(parts) == 2 || len(parts[2]) == 0 {
		return nil, nil
	}
	return parts[2], nil
}

// seedKey names the key that a seed is encrypted to, from its form: a point on an elliptic curve is two
// numbers, each with its length before it, and what RSA encrypts is as long as the key. It is empty for
// any other.
func seedKey(seed []byte) string {
	if half := len(seed) / 2; len(seed)%2 == 0 && half > 2 &&
		int(binary.BigEndian.Uint16(seed)) == half-2 && int(binary.BigEndian.Uint16(seed[half:])) == half-2 {
		switch half - 2 {
		case 32:
			return "P-256"
		case 48:
			return "P-384"
		case 66:
			return "P-521"
		}
	}
	switch len(seed) {
	case 256, 384, 512:
		return fmt.Sprintf("RSA-%d", len(seed)*8)
	}
	return ""
}
