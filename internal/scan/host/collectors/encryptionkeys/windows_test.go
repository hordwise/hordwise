package encryptionkeys

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
)

// The files in testdata/windows are the Personal store of a throwaway user of Windows Server 2028
// (2027-01-01), who has since been removed: certificates for EFS (made by Windows when the user
// encrypted a file), email to encrypt and to sign, documents, and one for EFS, email and signing in.
const store = "Users/hwefsuser/AppData/Roaming/Microsoft/SystemCertificates/My/Certificates"

// TestWindowsUsersCertificates: those that protect data are listed, without the names in them.
func TestWindowsUsersCertificates(t *testing.T) {
	root := t.TempDir()
	if err := os.CopyFS(filepath.Join(root, store), os.DirFS("testdata/windows")); err != nil {
		t.Fatal(err)
	}
	keys := scanned(t, root)
	got := map[string]string{}
	for _, k := range keys {
		got[filepath.Base(k.File)[:4]] = k.Program
		if k.Owner != homeOwner("hwefsuser") || k.Algorithm != "RSA" || k.Bits != 2048 || k.Use != encryptionkeyreport.UseEncryption || k.Line != 0 {
			t.Errorf("got %+v", k)
		}
	}
	want := map[string]string{"8C58": "Windows EFS", "BEA2": "Windows EFS, email (S/MIME)", "C75A": "Windows document (CMS)", "D575": "Windows email (S/MIME)"}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for name, program := range want {
		if got[name] != program {
			t.Errorf("%s: got %q, want %q", name, got[name], program)
		}
	}
	text, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"CN=", "hwefs document", "hwefs mail", "pqc.test"} {
		if strings.Contains(string(text), name) {
			t.Errorf("%q is in the report: %s", name, text)
		}
	}
}

func TestIsWindowsCertificate(t *testing.T) {
	thumbprint := strings.Repeat("0aF", 13) + "1"
	for path, want := range map[string]bool{
		"/Users/a/AppData/Roaming/Microsoft/SystemCertificates/My/Certificates/" + thumbprint:      true,
		"/users/a/appdata/roaming/microsoft/systemcertificates/MY/certificates/" + thumbprint:      true,
		"/Users/a/AppData/Roaming/Microsoft/SystemCertificates/My/Keys/" + thumbprint:              false,
		"/Users/a/AppData/Roaming/Microsoft/SystemCertificates/Request/Certificates/" + thumbprint: false,
		"/Users/a/AppData/Roaming/Microsoft/SystemCertificates/My/Certificates/readme":             false,
		thumbprint: false,
	} {
		if got := isWindowsCertificate(path); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
}

// withoutProperty drops one property from a stored certificate.
func withoutProperty(data []byte, id byte) []byte {
	kept := []byte{}
	for len(data) >= 12 {
		end := 12 + int(data[8]) + int(data[9])<<8
		if data[0] != id {
			kept = append(kept, data[:end]...)
		}
		data = data[end:]
	}
	return kept
}

// TestCertificateOfSomebodyElse: one without a private key opens nothing for this user.
func TestCertificateOfSomebodyElse(t *testing.T) {
	data, err := os.ReadFile("testdata/windows/8C58AA29DC10C16FDADC642D5D7506FF6BE29465")
	if err != nil {
		t.Fatal(err)
	}
	if key, err := parseWindowsCertificate(data); err != nil || key == nil {
		t.Fatalf("got %v, %v", key, err)
	}
	if key, err := parseWindowsCertificate(withoutProperty(data, 2)); err != nil || key != nil {
		t.Errorf("without a private key: got %v, %v", key, err)
	}
	if _, err := parseWindowsCertificate(withoutProperty(data, 32)); err == nil {
		t.Error("no certificate, and no error")
	}
}

// FuzzParseWindowsCertificate: a damaged file gives an error, or a key that says something.
func FuzzParseWindowsCertificate(f *testing.F) {
	files, err := filepath.Glob("testdata/windows/*")
	if err != nil || len(files) == 0 {
		f.Fatal("no samples", err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := parseWindowsCertificate(data)
		if err == nil && key != nil && (key.Algorithm == "") == (key.NotRead == "") {
			t.Errorf("got %+v", key)
		}
	})
}
