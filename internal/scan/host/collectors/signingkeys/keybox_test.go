package signingkeys

import (
	"encoding/binary"
	"os"
	"slices"
	"testing"
)

// samples are the keyboxes that GnuPG made for the tests of collectors/encryptionkeys.
const samples = "../encryptionkeys/testdata/"

// TestPublicKeys reads a keybox, with its subkeys that only encrypt.
func TestPublicKeys(t *testing.T) {
	data, err := os.ReadFile(samples + "gnupg-2.2/pubring.kbx")
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, key := range PublicKeys(data) {
		use := ""
		if key.CanSign {
			use += " signs"
		}
		if key.CanEncrypt {
			use += " encrypts"
		}
		got = append(got, key.Algorithm+" "+key.Curve+use)
	}
	want := []string{"RSA  signs", "RSA  encrypts", "ECDSA P-256 signs", "ECDH P-384 encrypts", "DSA  signs", "Elgamal  encrypts", "Ed25519  signs", "ECDH Curve25519 encrypts"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}

	// A damaged length ends the reading, and what came before it stays.
	for cut := range data {
		PublicKeys(data[:cut])
	}
	blob := make([]byte, 20)
	binary.BigEndian.PutUint32(blob, 20)
	blob[4] = keyboxOpenPGP
	binary.BigEndian.PutUint32(blob[8:], 0xFFFFFFF0) // far outside
	binary.BigEndian.PutUint32(blob[12:], 0x20)
	if keys := PublicKeys(append(slices.Clone(data), blob...)); len(keys) != len(want) {
		t.Errorf("with a damaged blob: %d keys", len(keys))
	}
}

func FuzzPublicKeys(f *testing.F) {
	for _, name := range []string{"gnupg-2.2", "gnupg-2.5"} {
		if data, err := os.ReadFile(samples + name + "/pubring.kbx"); err == nil {
			f.Add(data)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) { PublicKeys(data) })
}
