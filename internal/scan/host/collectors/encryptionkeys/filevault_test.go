package encryptionkeys

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
)

// The files in testdata/filevault were made with macOS 26.7's own "security" program, for a
// throwaway certificate (2027-01-01). The envelope has a text in it, and is no real recovery key.
func fileVaultSample(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata/filevault", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// onMac gives the keys found on a Mac with these files.
func onMac(t *testing.T, files map[string][]byte) []encryptionkeyreport.Key {
	t.Helper()
	root := t.TempDir()
	put(t, root, files)
	report := &machinereport.Report{}
	report.Machine.OS = "darwin"
	Collector{}.Collect(report, root, collecting.NewWorkspace())
	if len(report.Problems) > 0 {
		t.Errorf("problems: %q", report.Problems)
	}
	return report.EncryptionKeys
}

func TestFileVault(t *testing.T) {
	got := onMac(t, map[string][]byte{escrowedRecoveryKey: fileVaultSample(t, "FileVaultPRK.dat"), recoveryKeychain: fileVaultSample(t, "FileVaultMaster.keychain")})
	want := []encryptionkeyreport.Key{
		{File: escrowedRecoveryKey, Owner: "machine", Program: "macOS FileVault", Use: encryptionkeyreport.UseDiskRecovery, PublicOnly: true, Algorithm: "RSA", Bits: 2048},
		{File: recoveryKeychain, Owner: "machine", Program: "macOS FileVault", Use: encryptionkeyreport.UseDiskRecoveryOrganisation, PublicOnly: true, Algorithm: "RSA", Bits: 2048}}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v", got)
	}
	if got := onMac(t, nil); len(got) != 0 {
		t.Errorf("without the files: %+v", got)
	}
}

// TestFileVaultNotRead: a file that says nothing is listed with the reason.
func TestFileVaultNotRead(t *testing.T) {
	got := onMac(t, map[string][]byte{escrowedRecoveryKey: []byte("<plist>"), recoveryKeychain: []byte("SQLite format 3")})
	if len(got) != 2 || got[0].NotRead != errForm.Error() || got[1].NotRead == "" || got[0].Algorithm+got[1].Algorithm != "" {
		t.Errorf("got %+v", got)
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return // file permissions do not stop this user
	}
	root := t.TempDir()
	put(t, root, map[string][]byte{escrowedRecoveryKey: nil})
	if err := os.Chmod(filepath.Join(root, escrowedRecoveryKey), 0); err != nil {
		t.Fatal(err)
	}
	if keys := readFileVault(root); len(keys) != 1 || keys[0].NotRead != whyNotOpened(os.ErrPermission) {
		t.Errorf("got %+v", keys)
	}
}

// element makes an element in the strict form.
func element(tag byte, parts ...[]byte) []byte {
	content := bytes.Join(parts, nil)
	if len(content) < 128 {
		return append([]byte{tag, byte(len(content))}, content...)
	}
	return append([]byte{tag, 0x82, byte(len(content) >> 8), byte(len(content))}, content...)
}

var (
	envelopedData = element(tagObject, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 3})
	oaep          = element(tagObject, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 7})
	zero          = element(0x02, []byte{0})
)

// envelope makes the start of an envelope for these recipients.
func envelope(before []byte, recipients ...[]byte) []byte {
	return element(tagSequence, envelopedData, element(tagContext0, element(tagSequence, zero, before, element(tagSet, recipients...))))
}

// TestEnvelopes: forms that the sample does not have.
func TestEnvelopes(t *testing.T) {
	rsa := func(algorithm []byte, length int) []byte {
		return element(tagSequence, zero, element(0x80, make([]byte, 20)), element(tagSequence, algorithm), element(tagOctets, make([]byte, length)))
	}
	for name, test := range map[string]struct {
		data []byte
		bits int
		err  error
	}{
		"strict, with OAEP and RSA 4096": {envelope(nil, rsa(oaep, 512)), 4096, nil},
		"with the sender's part":         {envelope(element(tagContext0), rsa(oaep, 256)), 2048, nil},
		"another algorithm":              {envelope(nil, rsa(envelopedData, 256)), 0, errOtherKey},
		"key agreement":                  {envelope(nil, element(0xa1, zero)), 0, errOtherKey},
		"nobody":                         {envelope(nil), 0, errOtherKey},
		"too short for RSA":              {envelope(nil, rsa(oaep, 20)), 0, errOtherKey},
		"another kind of content":        {element(tagSequence, oaep, element(tagContext0)), 0, errForm},
		"empty":                          {nil, 0, errForm},
		"never ends":                     {bytes.Repeat([]byte{tagSequence, 0x80}, 5000), 0, errForm},
	} {
		public, publicOnly, err := describeEnvelope(bytes.NewReader(test.data))
		if err != test.err || int(public.Bits) != test.bits || !publicOnly {
			t.Errorf("%s: got %+v, %v", name, public, err)
		}
	}
}

// reads notes which bytes of a file are read.
type reads struct {
	file io.ReaderAt
	seen map[int64]bool
}

func (r reads) ReadAt(p []byte, at int64) (int, error) {
	for i := range p {
		r.seen[at+int64(i)] = true
	}
	return r.file.ReadAt(p, at)
}

// TestRecoveryKeyIsNotRead: the encrypted parts stay unread. The first is as long as the key. Of what
// follows it, only the tag and the length of the next element are read.
func TestRecoveryKeyIsNotRead(t *testing.T) {
	data := fileVaultSample(t, "FileVaultPRK.dat")
	start := int64(bytes.Index(data, []byte{tagOctets, 0x82, 1, 0})) + 4
	if start < 4 {
		t.Fatal("no encrypted key in the sample")
	}
	watched := reads{bytes.NewReader(data), map[int64]bool{}}
	if _, _, err := describeEnvelope(watched); err != nil {
		t.Fatal(err)
	}
	for at := range watched.seen {
		if after := start + 256; at >= start && at != after && at != after+1 {
			t.Errorf("read the byte at %d, and the encrypted parts start at %d", at, start)
		}
	}
}

// FuzzEnvelope: a damaged file gives an error or an RSA key of a possible size.
func FuzzEnvelope(f *testing.F) {
	f.Add(fileVaultSample(f, "FileVaultPRK.dat"))
	f.Fuzz(func(t *testing.T, data []byte) {
		public, _, err := describeEnvelope(bytes.NewReader(data))
		if (err == nil) != (public.Algorithm == "RSA" && public.Bits >= 512 && public.Bits <= 16384) {
			t.Errorf("got %+v, %v", public, err)
		}
	})
}
