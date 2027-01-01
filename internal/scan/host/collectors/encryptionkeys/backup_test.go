package encryptionkeys

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/certfiles"
)

// backupPEM is a throwaway key in the forms that the programs keep it in.
type backupPEM struct{ private, certificate, public string }

func newBackupPEM(t *testing.T, bits int) backupPEM {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "backup"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	text := func(label string, data []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: data}))
	}
	return backupPEM{text("PRIVATE KEY", private), text("CERTIFICATE", certificate), text("PUBLIC KEY", public)}
}

// encryptedKey is how a private key with a password starts: nothing says what kind it is.
const encryptedKey = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFNTBfBgkqhkiG9w0B\n-----END ENCRYPTED PRIVATE KEY-----\n"

func TestBackupKeys(t *testing.T) {
	own, master := newBackupPEM(t, 2048), newBackupPEM(t, 3072)
	root := t.TempDir()
	write(t, root, map[string]string{
		"etc/bacula/bacula-fd.conf": `Director { Name = dir; Password = "` + secret + `" }
FileDaemon {
  Name = fd
  PKI Signatures = Yes
  PKI Encryption = Yes          # encrypts
  PKI Keypair = "/etc/bacula/fd.pem"
  PKI Master Key = "/etc/bacula/master.cert"
  PKI Master Key = /etc/bacula/gone.cert
}`,
		"etc/bacula/fd.pem":      own.private + own.certificate,
		"etc/bacula/master.cert": master.certificate,
		// Only signs.
		"etc/other/bacula-fd.conf": "FileDaemon {\n PKI Signatures = Yes\n PKI Keypair = /etc/other/signs.pem\n}",
		"etc/other/signs.pem":      own.private + own.certificate,
		// Bareos's settings in folders. The first key is listed already.
		"etc/bareos/bareos-fd.d/client/myself.conf": "Client {\n pkiencryption=yes; P K I KeyPair=/etc/bacula/fd.pem\n PKI Master Key = /etc/bareos/a.cert, \"relative.cert\"\n}",
		"etc/bareos/a.cert":                         master.certificate,
		// Known by their names.
		"etc/pve/priv/storage/offsite.master.pem":           master.public,
		"etc/pve/priv/storage/offsite.enc":                  `{"data": "` + secret + `"}`,
		"home/bob/.config/proxmox-backup/master-public.pem": master.public,
		"srv/keys/master-private.pem":                       encryptedKey,
		"srv/keys/master-public.pem":                        master.public,
		"srv/alone/master-private.pem":                      encryptedKey,
		"var/lib/amanda/backup-privkey.pem":                 own.private,
		"var/lib/amanda/backup-pubkey.pem":                  own.public,
		"srv/notes/backup-pubkey.pem":                       "my " + secret,
		"srv/odd/backup-pubkey.pem":                         "-----BEGIN OTHER PRIVATE KEY-----\n" + secret + "\n-----END OTHER PRIVATE KEY-----\n" + own.public,
	})
	got := []string{}
	for _, k := range scanned(t, root) {
		got = append(got, fmt.Sprintf("%s|%s|%s|%s %d|%s|%v|%s", k.File, k.Owner, k.Program, k.Algorithm, k.Bits, k.Use, k.PublicOnly, k.NotRead))
	}
	want := []string{
		"/etc/bacula/fd.pem|machine|Bacula|RSA 2048|backups|false|",
		"/etc/bacula/master.cert|machine|Bacula|RSA 3072|backups (master key)|true|",
		"/etc/bacula/gone.cert|machine|Bacula| 0||false|the file that the settings name does not exist",
		"/etc/bareos/a.cert|machine|Bareos|RSA 3072|backups (master key)|true|",
		"relative.cert|machine|Bareos| 0||false|the settings do not give its full path",
		"/etc/pve/priv/storage/offsite.master.pem|machine|Proxmox Backup|RSA 3072|backups (master key)|true|",
		"/home/bob/.config/proxmox-backup/master-public.pem|" + homeOwner("bob") + "|Proxmox Backup|RSA 3072|backups (master key)|true|",
		"/srv/alone/master-private.pem|machine|Proxmox Backup| 0||false|a password protects it, which hides what kind of key it is",
		"/srv/keys/master-private.pem|machine|Proxmox Backup|RSA 3072|backups (master key)|false|",
		"/var/lib/amanda/backup-privkey.pem|machine|Amanda|RSA 2048|backups|false|",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestCertificateFilesAgree: a key listed here is not listed again among the certificate files as
// proof of identity, and a copy of its certificate is judged in the same way.
func TestCertificateFilesAgree(t *testing.T) {
	own, master, web := newBackupPEM(t, 2048), newBackupPEM(t, 2048), newBackupPEM(t, 2048)
	root := t.TempDir()
	files := map[string]string{
		"etc/bacula/bacula-fd.conf": "FileDaemon {\n PKI Encryption = Yes\n PKI Keypair = /etc/bacula/fd.pem\n PKI Master Key = /etc/bacula/master.cert\n}",
		"etc/bacula/fd.pem":         own.private + own.certificate,
		"etc/bacula/copy.pem":       own.certificate,
		"etc/bacula/master.cert":    master.certificate,
		"etc/bacula/master.key":     master.private, // which is why master.cert is listed again
		"etc/bacula/fd.key":         own.private,    // shown with fd.cert
		"etc/bacula/fd.cert":        own.certificate,
		"etc/web/web.pem":           web.certificate,
	}
	write(t, root, files)
	report, work := &machinereport.Report{}, collecting.NewWorkspace()
	work.Note(baculaTopic, "/etc/bacula/bacula-fd.conf")
	for file := range files {
		if !strings.HasSuffix(file, ".conf") {
			work.Note(certfiles.FileTopic, "/"+file)
		}
	}
	Collector{}.Collect(report, root, work)
	certfiles.Collector{}.Collect(report, root, work)
	got := []string{}
	for _, c := range report.CertificateFiles {
		got = append(got, fmt.Sprint(c.Path, " ", c.DataUses, " ", c.PrivateKey))
	}
	want := []string{"/etc/bacula/copy.pem [backups] ", "/etc/bacula/fd.cert [backups] /etc/bacula/fd.key", "/etc/bacula/master.cert [backups] /etc/bacula/master.key", "/etc/web/web.pem [] "}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	if left := report.FilesLeftOut; len(left) != 1 || left[0].Reason != "Listed under Encryption keys" || left[0].Files != 1 {
		t.Errorf("left out: %+v", left)
	}
}

// noFiles is for settings that name no others.
func noFiles(string) (io.ByteReader, io.Closer, error) { return nil, nil, errors.New("no files") }

func TestBaculaSettings(t *testing.T) {
	const on = "PKI Encryption = yes\n"
	for name, test := range map[string]struct{ text, want string }{
		"plain":                   {"Client {\n" + on + "PKI Keypair = /k\n}", "[{true /k []}]"},
		"a brace on its own":      {"Client\n{\n" + on + "}", "[{true  []}]"},
		"one line":                {"client{pki encryption=true;pki keypair=\"/a b;}\"}", "[{true /a b;} []}]"},
		"bareos's old form":       {"Client { PKIEncryption = 1 }", "[{true  []}]"},
		"a windows path":          {`Client { PKI Keypair = "C:\\Bacula\\k.pem" }`, `[{false C:\Bacula\k.pem []}]`},
		"masters":                 {"Client { PKI Master Key = /a, \"/b\"\nPKI Master Key = /c\n}", "[{false  [/a /b /c]}]"},
		"a comment":               {"Client { # }\n# PKI Encryption = yes\nPKI Keypair = /k # note\n}", "[{false /k []}]"},
		"off":                     {"Client { PKI Encryption = no }", "[{false  []}]"},
		"another block":           {"Director {\n" + on + "}\nMessages { PKI Keypair = /k }", "[]"},
		"a block inside":          {"Client { Inner {\n" + on + "}\nPKI Keypair = /k\n}", "[{false /k []}]"},
		"two clients":             {"Client {\n" + on + "}\nClient { PKI Keypair = /k }", "[{true  []} {false /k []}]"},
		"a brace in quotes":       {"Client { Password = \"a}\\\"}\"\n" + on + "}", "[{true  []}]"},
		"quotes over two lines":   {"Client { Plugin = \"a\"\n  \"b = c\"\n" + on + "}", "[{true  []}]"},
		"no end":                  {"Client {\n" + on, "[]"},
		"ends that start nothing": {"}}}Client {\n" + on + "}", "[{true  []}]"},
		"empty":                   {"", "[]"},
	} {
		if got := fmt.Sprint(parseBacula(strings.NewReader(test.text), noFiles)); got != test.want {
			t.Errorf("%s: got %s, want %s", name, got, test.want)
		}
	}
}

// TestBaculaIncludes: "@" puts another file in its place, and neither a loop nor a command is
// followed.
func TestBaculaIncludes(t *testing.T) {
	files := map[string]string{"/pki": "PKI Encryption = yes\nPKI Keypair = /k\n", "/loop": "@/loop\n@/loop\n"}
	opened := 0
	open := func(path string) (io.ByteReader, io.Closer, error) {
		opened++
		text, found := files[path]
		if !found {
			return nil, nil, os.ErrNotExist
		}
		return strings.NewReader(text), io.NopCloser(nil), nil
	}
	got := fmt.Sprint(parseBacula(strings.NewReader("@/none\nClient {\n@/pki\n@|\"cat /pki\"\n@relative\n@/loop\n}"), open))
	if got != "[{true /k []}]" || opened > maxIncludes {
		t.Errorf("got %s, after opening %d files", got, opened)
	}
}

// TestDropsOtherSettings: no value but those of the three settings is kept while reading, not even
// for a moment. What the reader holds is looked at after every byte.
func TestDropsOtherSettings(t *testing.T) {
	text := "Director {\n Password = \"" + secret + "\"\n}\nClient {\n Password = " + secret + "\n PKI Encryption = yes\n TLS Key = \"x\"\n\"" + secret + "\"\n}\n"
	reader := &baculaReader{open: noFiles}
	watching := &heldWatch{data: strings.NewReader(text), look: func() {
		if held := fmt.Sprintf("%+v %+v %+v", reader.blocks, reader.current, reader.clients); strings.Contains(held, secret[:4]) {
			t.Fatalf("it holds %s", held)
		}
	}}
	reader.read(watching, 0)
	if len(reader.clients) != 1 || !reader.clients[0].encrypts {
		t.Errorf("got %+v", reader.clients)
	}
	// A value that is not wanted has nowhere to go.
	if end := readValue(strings.NewReader(secret+"\n"), nil); end != '\n' {
		t.Errorf("ended at %q", end)
	}
}

type heldWatch struct {
	data io.ByteReader
	look func()
}

func (w *heldWatch) ReadByte() (byte, error) {
	w.look()
	return w.data.ReadByte()
}

func FuzzBaculaSettings(f *testing.F) {
	f.Add("Client { PKI Encryption = yes\nPKI Keypair = \"/k\"\n PKI Master Key = /a,/b }")
	f.Add("FileDaemon\n{\n@/x\n# a\n}}")
	f.Fuzz(func(t *testing.T, text string) {
		open := func(string) (io.ByteReader, io.Closer, error) { return strings.NewReader(text), io.NopCloser(nil), nil }
		for _, client := range parseBacula(strings.NewReader(text), open) {
			if len(client.masters) > maxMasterKeys || len(client.keypair) > maxSettingValue {
				t.Errorf("over the limits: %d keys", len(client.masters))
			}
		}
	})
}

// TestBackupSettingsCannotBeOpened: the report says so, as the keys are then missing.
func TestBackupSettingsCannotBeOpened(t *testing.T) {
	if os.Getuid() <= 0 {
		t.Skip("needs a user who may not read every file")
	}
	root := t.TempDir()
	write(t, root, map[string]string{"etc/bacula/bacula-fd.conf": "Client {}"})
	if err := os.Chmod(filepath.Join(root, "etc/bacula/bacula-fd.conf"), 0); err != nil {
		t.Fatal(err)
	}
	report, work := &machinereport.Report{}, collecting.NewWorkspace()
	work.Note(baculaTopic, "/etc/bacula/bacula-fd.conf")
	Collector{}.Collect(report, root, work)
	if len(report.Problems) != 1 {
		t.Errorf("problems: %+v", report.Problems)
	}
}
