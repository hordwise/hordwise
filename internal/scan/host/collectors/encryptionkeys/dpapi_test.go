package encryptionkeys

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
)

// testdata/dpapi/BK-PQC is a real copy of the public key of a test domain (Windows Server 2028,
// 2027-01-01). Only the lengths and the certificate are left in it: the rest is zeros.
const protect = "AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-500/"

// labKey is the identifier of that key, as the master keys of the domain's users had it.
var labKey = domainKeyID{0xd4, 0xd2, 0xd1, 0x91, 0xbe, 0x84, 0x52, 0x4e, 0xb7, 0xd7, 0xfc, 0xe8, 0x86, 0xd8, 0xa5, 0xdb}

// secretPart fills the encrypted parts of the made-up master keys.
const secretPart = 0x5a

// masterKey makes the file of a master key, laid out as the real ones were. encrypted is the
// length of what the domain's key encrypts, or 0 for a user who is not in a domain.
func masterKey(id domainKeyID, version, encrypted uint32) []byte {
	lengths := []uint64{176, 144, 20, 0}
	domain := []byte{}
	if encrypted > 0 {
		for _, n := range []uint32{version, encrypted, 144} {
			domain = binary.LittleEndian.AppendUint32(domain, n)
		}
		domain = append(append(domain, id[:]...), bytes.Repeat([]byte{secretPart}, int(encrypted)+144)...)
		lengths[2], lengths[3] = 0, uint64(len(domain))
	}
	file := make([]byte, 96)
	file[0] = 2
	for _, n := range lengths {
		file = binary.LittleEndian.AppendUint64(file, n)
	}
	file = append(file, bytes.Repeat([]byte{secretPart}, int(lengths[0]+lengths[1]+lengths[2]))...)
	return append(file, domain...)
}

// put writes files under a folder.
func put(t *testing.T, root string, files map[string][]byte) {
	t.Helper()
	for name, data := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func labPublicKey(t testing.TB) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/dpapi/BK-PQC")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

const guid = "3a63c5b1-dff7-4c84-a5dd-3a56d4138e1e"

// TestDomainKey: the key is listed once, whoever has a copy and however many master keys name it.
func TestDomainKey(t *testing.T) {
	root, public := t.TempDir(), labPublicKey(t)
	put(t, root, map[string][]byte{
		"Users/ann/" + protect + "BK-PQC":    public,
		"Users/ann/" + protect + guid:        masterKey(labKey, 3, 256),
		"Users/ann/" + protect + "Preferred": make([]byte, 24),
		"Users/bob/" + protect + "BK-PQC":    public,
		"Users/bob/" + protect + guid:        masterKey(labKey, 3, 256),
		// A user of the machine, whose master key has no copy for a domain.
		"Users/local/" + protect + guid: masterKey(domainKeyID{}, 0, 0),
	})
	want := encryptionkeyreport.Key{File: "/Users/ann/" + protect + "BK-PQC", Owner: "domain PQC", Program: "Windows DPAPI",
		Use: encryptionkeyreport.UseSavedSecrets, PublicOnly: true, Algorithm: "RSA", Bits: 2048}
	if keys := scanned(t, root); !slices.Equal(keys, []encryptionkeyreport.Key{want}) {
		t.Errorf("got %+v", keys)
	}
}

// TestDomainKeyFromMasterKeys: a master key tells of the domain's key if its public half is not
// there, or is a newer one.
func TestDomainKeyFromMasterKeys(t *testing.T) {
	root := t.TempDir()
	put(t, root, map[string][]byte{
		"Users/ann/" + protect + "BK-PQC": labPublicKey(t),
		"Users/ann/" + protect + guid:     masterKey(domainKeyID{1}, 2, 128),
		"Users/bob/" + protect + guid:     masterKey(domainKeyID{2}, 3, 256),
		// Windows 2000's form, which has no public key.
		"Users/old/" + protect + guid: masterKey(domainKeyID{3}, 1, 256),
	})
	got := []string{}
	for _, k := range scanned(t, root) {
		got = append(got, strings.Split(k.File, "/")[2]+" "+filepath.Base(k.File)[:2]+" "+k.Owner+" "+strconv.Itoa(int(k.Bits)))
	}
	if want := []string{"ann BK domain PQC 2048", "ann 3a domain PQC 1024", "bob 3a domain 2048"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// watchedReader fails the test if an encrypted part is read.
type watchedReader struct {
	t    *testing.T
	file *bytes.Reader
}

func (r watchedReader) ReadAt(p []byte, at int64) (int, error) {
	n, err := r.file.ReadAt(p, at)
	if bytes.IndexByte(p[:n], secretPart) >= 0 {
		r.t.Errorf("read an encrypted part, at %d", at)
	}
	return n, err
}

// TestEncryptedPartsAreNotRead: nothing of a user's master key goes into memory.
func TestEncryptedPartsAreNotRead(t *testing.T) {
	data := masterKey(labKey, 3, 256)
	id, bits, err := parseMasterKey(watchedReader{t, bytes.NewReader(data)}, int64(len(data)))
	if err != nil || id != labKey || bits != 2048 {
		t.Errorf("got %x, %d, %v", id, bits, err)
	}
}

func TestDPAPINames(t *testing.T) {
	for path, want := range map[string][2]bool{
		"/Users/a/" + protect + "BK-PQC":                               {true, false},
		"/users/a/appdata/roaming/microsoft/protect/s-1-5-21-1/bk-pqc": {true, false},
		"/Users/a/" + protect + guid:                                   {false, true},
		"/Users/a/" + protect + "BK-":                                  {false, false},
		"/Users/a/" + protect + "Preferred":                            {false, false},
		"/Users/a/" + protect + strings.Repeat("a", 36):                {false, false},
		"/Users/a/AppData/Roaming/Microsoft/Protect/BK-PQC":            {false, false},
		"/srv/S-1-5-21-1/" + guid:                                      {false, false},
		"BK-PQC":                                                       {false, false},
	} {
		if got := [2]bool{isDomainKey(path), isMasterKey(path)}; got != want {
			t.Errorf("%s: got %v", path, got)
		}
	}
}

// FuzzDomainKey: a damaged file gives an error or an RSA key.
func FuzzDomainKey(f *testing.F) {
	f.Add(labPublicKey(f))
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, public, err := parseDomainKey(data); err == nil && (public.Algorithm != "RSA" || public.Bits <= 0) {
			t.Errorf("got %+v", public)
		}
	})
}

// FuzzMasterKey: a damaged file gives an error, no key, or one of a possible size.
func FuzzMasterKey(f *testing.F) {
	f.Add(masterKey(labKey, 3, 256))
	f.Add(masterKey(domainKeyID{}, 0, 0))
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, bits, err := parseMasterKey(bytes.NewReader(data), int64(len(data))); err != nil && bits != 0 || bits < 0 || bits > 16384 {
			t.Errorf("got %d bits, %v", bits, err)
		}
	})
}
