package certfiles_test

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/certread"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/certfiles"
)

// collect puts files in a folder and gives the report of them, with paths
// inside the folder.
func collect(t *testing.T, report *machinereport.Report, files map[string][]byte) *machinereport.Report {
	t.Helper()
	folder := t.TempDir()
	work := collecting.NewWorkspace()
	for name, content := range files {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		work.Note(certfiles.FileTopic, path)
	}
	certfiles.CollectCertificateFiles(report, work, "/", nil, time.Now())
	for i, c := range report.CertificateFiles {
		report.CertificateFiles[i].Path = filepath.Base(c.Path)
	}
	for i, k := range report.KeyFiles {
		report.KeyFiles[i].Path = filepath.Base(k.Path)
	}
	return report
}

// testKeystore is one of the certificate reader's test files.
func testKeystore(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "certread", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// What could not be read is said, beside what was: a file is never left out of
// the report because it is damaged.
func TestUnreadIsSaid(t *testing.T) {
	_, one, key := testCertificate(t, "one.example")
	block, _ := pem.Decode(one)
	block.Bytes[4] = 0x31
	broken := pem.EncodeToMemory(block)
	const damaged = "The certificate is damaged, or in a form that is not allowed"

	report := collect(t, &machinereport.Report{}, map[string][]byte{
		"broken.crt":     broken,
		"both.pem":       append(append([]byte{}, one...), broken...),
		"key-first.pem":  append(append([]byte{}, key...), broken...),
		"secret.jks":     testKeystore(t, "java-secret-key.jceks"),
		"encrypted.p12":  testKeystore(t, "java-aes.p12"),
		"keystore.p12":   testKeystore(t, "java-plain.p12"),
		"not-a-cert.crt": []byte("hello\n"),
		"alone.pem":      key,
		"not-a-key.key":  []byte("hello\n"),
	})
	type row struct{ path, notRead, subject, key string }
	want := []row{
		{"both.pem", "1 certificate in it is damaged, or in a form that is not allowed", "", ""},
		{"both.pem", "", "CN=one.example", ""},
		{"broken.crt", damaged, "", ""},
		{"encrypted.p12", "its certificates are encrypted with a password, which Hordwise does not guess", "", "in the keystore (2 keys)"},
		{"key-first.pem", damaged, "", "in the same file"},
		{"keystore.p12", "", "CN=trusted.example.com", "in the keystore"},
		{"keystore.p12", "", "CN=own.example.com", "in the keystore"},
		{"secret.jks", "entry 2 is a secret key, which cannot be passed over; the rest was not read", "", ""},
		{"secret.jks", "", "CN=trusted.example.com", ""},
	}
	if len(report.CertificateFiles) != len(want) {
		t.Fatalf("got %d rows, want %d: %+v", len(report.CertificateFiles), len(want), report.CertificateFiles)
	}
	for i, c := range report.CertificateFiles {
		if got := (row{c.Path, c.NotRead, c.Subject, c.PrivateKey}); got != want[i] {
			t.Errorf("got  %+v\nwant %+v", got, want[i])
		}
	}
	if len(report.KeyFiles) != 1 || report.KeyFiles[0].Path != "alone.pem" || report.KeyFiles[0].DescribedFrom != "" {
		t.Errorf("keys: %+v", report.KeyFiles)
	}
	if len(report.FilesLeftOut) != 0 {
		t.Errorf("left out: %+v", report.FilesLeftOut)
	}
}

// Files that hold only certificates listed elsewhere are counted, and a bundle
// that starts with a key is still a bundle.
func TestCountedFiles(t *testing.T) {
	certificate, one, key := testCertificate(t, "machine.example")
	report := &machinereport.Report{Certificates: []certreport.MachineCertificate{{SHA256Fingerprint: certread.Fingerprint(certificate)}}}
	collect(t, report, map[string][]byte{"copy.crt": one, "bundle.pem": append(key, bytes.Repeat(one, 21)...)})
	left := map[string]int{}
	for _, l := range report.FilesLeftOut {
		left[l.Reason] = l.Files
	}
	if len(left) != 2 || left[certfiles.LeftMachine] != 1 || left[certfiles.LeftBundles] != 1 ||
		len(report.CertificateFiles)+len(report.KeyFiles) != 0 {
		t.Errorf("left out %v, certificates %+v, keys %+v", left, report.CertificateFiles, report.KeyFiles)
	}
}

// A .key file that starts with its certificate: the certificate is listed, with
// its key in the same file, as one in a .pem is. A key alone is still a key.
func TestCertificateBeforeItsKey(t *testing.T) {
	_, one, key := testCertificate(t, "one.example")
	report := collect(t, &machinereport.Report{}, map[string][]byte{
		"both.key":  append(append([]byte{}, one...), key...),
		"alone.key": key,
	})
	if len(report.CertificateFiles) != 1 || report.CertificateFiles[0].Path != "both.key" || report.CertificateFiles[0].PrivateKey != "in the same file" {
		t.Errorf("certificates: %+v", report.CertificateFiles)
	}
	if len(report.KeyFiles) != 1 || report.KeyFiles[0].Path != "alone.key" {
		t.Errorf("keys: %+v", report.KeyFiles)
	}
}

// Files with the same unreadable certificate are one row, which names the copies. One with
// another owner, or with a private key, keeps a row of its own.
func TestUnreadCopiesAreOneRow(t *testing.T) {
	_, one, key := testCertificate(t, "one.example")
	block, _ := pem.Decode(one)
	block.Bytes[4] = 0x31
	broken := pem.EncodeToMemory(block)
	withKey := append(append([]byte{}, key...), broken...)
	report := collect(t, &machinereport.Report{}, map[string][]byte{
		"a.crt": broken, "b.crt": broken, "c.crt": append([]byte("another\n"), broken...), "d.crt": broken,
		"e.pem": withKey, "f.pem": withKey,
	})
	got := []string{}
	for _, c := range report.CertificateFiles {
		names := []string{c.Path}
		for _, name := range c.Copies {
			names = append(names, filepath.Base(name))
		}
		got = append(got, strings.Join(names, "+"))
	}
	if want := "a.crt+b.crt+d.crt c.crt e.pem f.pem"; strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s", got, want)
	}
}
