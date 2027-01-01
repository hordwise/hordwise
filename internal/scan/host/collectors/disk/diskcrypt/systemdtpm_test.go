package diskcrypt

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

// blobOf makes a blob whose parts have these lengths.
func blobOf(parts ...[]byte) string {
	data := []byte{}
	for _, part := range parts {
		data = append(binary.BigEndian.AppendUint16(data, uint16(len(part))), part...)
	}
	return base64.StdEncoding.EncodeToString(data)
}

// pointOf makes the form of a point on a curve, with numbers of this many bytes.
func pointOf(size int) []byte {
	number := append(binary.BigEndian.AppendUint16(nil, uint16(size)), make([]byte, size)...)
	return append(number, number...)
}

// TestSystemdTPM: the lengths of the first two are those of systemd 257 on AlmaLinux 10, for a volume
// set up with the TPM and for one set up with its public key.
func TestSystemdTPM(t *testing.T) {
	private, public := make([]byte, 158), make([]byte, 78)
	usual, byKey := blobOf(private, public), blobOf(make([]byte, 108), public, pointOf(32))
	unknown := Method{Type: MethodTPM, Detail: "systemd, settings not understood", Unknown: true}
	for name, test := range map[string]struct {
		blob any
		want Method
	}{
		"with the TPM":            {usual, Method{Type: MethodTPM}},
		"with its public key":     {byKey, Method{Type: MethodTPMPublicKey, Detail: "P-256", Primitive: "P-256", PublicKey: true}},
		"P-384":                   {blobOf(private, public, pointOf(48)), Method{Type: MethodTPMPublicKey, Detail: "P-384", Primitive: "P-384", PublicKey: true}},
		"RSA":                     {blobOf(private, public, make([]byte, 256)), Method{Type: MethodTPMPublicKey, Detail: "RSA-2048", Primitive: "RSA-2048", PublicKey: true}},
		"another kind of key":     {blobOf(private, public, make([]byte, 50)), Method{Type: MethodTPMPublicKey, PublicKey: true}},
		"an empty third part":     {blobOf(private, public, nil), Method{Type: MethodTPM}},
		"a list of one":           {[]string{byKey}, Method{Type: MethodTPMPublicKey, Detail: "P-256", Primitive: "P-256", PublicKey: true}},
		"two, one made by a TPM":  {[]string{byKey, usual}, Method{Type: MethodTPM}},
		"one part":                {blobOf(private), unknown},
		"cut short":               {base64.StdEncoding.EncodeToString([]byte{0, 9, 1}), unknown},
		"not base64":              {"?", unknown},
		"another form altogether": {map[string]int{"a": 1}, unknown},
	} {
		written, err := json.Marshal(map[string]any{"type": "systemd-tpm2", "keyslots": []string{"1"}, "tpm2-blob": test.blob})
		if err != nil {
			t.Fatal(err)
		}
		read := token{}
		if err := json.Unmarshal(written, &read); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := tokenMethods(read); len(got) != 1 || got[0] != test.want {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

// FuzzSystemdTPM: a damaged blob never stops the scan, and a method's details are only a key's name.
func FuzzSystemdTPM(f *testing.F) {
	f.Add(blobOf(make([]byte, 108), make([]byte, 78), pointOf(32)))
	f.Fuzz(func(t *testing.T, blob string) {
		got := systemdTPMMethod(tpmBlobs{blob})
		if got.PublicKey && got.Detail != got.Primitive || len(got.Detail) > 40 || strings.Contains(got.Detail, "\n") {
			t.Errorf("got %+v", got)
		}
	})
}
