package encryptionkeys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
)

func TestDumponKey(t *testing.T) {
	for flags, want := range map[string]string{
		"":                                 "",
		"-Z":                               "",
		"-k /a.pem":                        "/a.pem",
		"-k/a.pem":                         "/a.pem",
		"-vZk /a.pem":                      "/a.pem",
		"-C aes256-cbc -k /a.pem":          "/a.pem",
		"-Ck /a.pem":                       "", // the cipher is "k"
		"-k /a.pem -k /b.pem":              "/b.pem",
		"-s 192.0.2.1 -c 192.0.2.2 -k /a ": "/a",
		"-k":                               "",
		"- -k /a.pem":                      "",
		"-- -k /a.pem":                     "",
	} {
		if got := dumponKey(flags); got != want {
			t.Errorf("%q: got %q, want %q", flags, got, want)
		}
	}
}

// TestCrashDumps: the key is found in either setting, unless dumps are off or not encrypted.
func TestCrashDumps(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	curve, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkix := func(key any) string {
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	const on = "dumpdev=\"AUTO\"\n"
	const refused = "the file does not have a key that FreeBSD accepts"
	for name, test := range map[string]struct {
		settings string
		file     string // of the key; "" if there is none
		want     string // "" for no key, "RSA", or why it was not read
	}{
		"flags":      {on + "dumpon_flags=\"-Z -k /etc/crash/public.pem\" # ours\n", "/etc/crash/public.pem", "RSA"},
		"deprecated": {on + "dumppubkey=\"/etc/crash/public.pem\"\n", "/etc/crash/public.pem", "RSA"},
		"both":       {on + "dumpon_flags=\"-k /gone.pem\"\ndumppubkey=/etc/crash/public.pem\n", "/etc/crash/public.pem", "RSA"},
		"off":        {"dumpdev=\"No\"\ndumpon_flags=\"-k /etc/crash/public.pem\"\n", "", ""},
		"no key":     {on, "", ""},
		"comment":    {on + "#dumpon_flags=\"-k /etc/crash/public.pem\"\n", "", ""},
		"missing":    {on + "dumpon_flags=\"-k /gone.pem\"\n", "/gone.pem", "the file that the settings name does not exist"},
		"relative":   {on + "dumpon_flags=\"-k public.pem\"\n", "public.pem", "the settings do not give its full path"},
		"curve":      {on + "dumpon_flags=\"-k /etc/crash/curve.pem\"\n", "/etc/crash/curve.pem", refused},
		"private":    {on + "dumpon_flags=\"-k /etc/crash/private.pem\"\n", "/etc/crash/private.pem", refused},
		"PKCS #1":    {on + "dumpon_flags=\"-k /etc/crash/pkcs1.pem\"\n", "/etc/crash/pkcs1.pem", refused},
	} {
		root := t.TempDir()
		write(t, root, map[string]string{
			"etc/defaults/rc.conf":  "dumpdev=\"NO\"\ndumpon_flags=\"\"\n",
			"etc/rc.conf":           test.settings,
			"etc/crash/public.pem":  pkix(&private.PublicKey),
			"etc/crash/curve.pem":   pkix(&curve.PublicKey),
			"etc/crash/private.pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(private)})),
			"etc/crash/pkcs1.pem":   string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&private.PublicKey)})),
		})
		report := &machinereport.Report{}
		report.Machine.OS = "freebsd"
		Collector{}.Collect(report, root, collecting.NewWorkspace())
		if len(report.Problems) > 0 {
			t.Errorf("%s: problems: %q", name, report.Problems)
		}
		want := encryptionkeyreport.Key{File: test.file, Owner: "machine", Program: "FreeBSD dumpon", PublicOnly: true}
		switch test.want {
		case "":
			if len(report.EncryptionKeys) != 0 {
				t.Errorf("%s: got %+v", name, report.EncryptionKeys)
			}
			continue
		case "RSA":
			want.Use, want.Algorithm, want.Bits = encryptionkeyreport.UseCrashDumps, "RSA", 2048
		default:
			want.NotRead = test.want
		}
		if len(report.EncryptionKeys) != 1 || report.EncryptionKeys[0] != want {
			t.Errorf("%s: got %+v, want %+v", name, report.EncryptionKeys, want)
		}
	}
}

// TestCrashDumpKeyCannotBeOpened: the key is listed, with the reason.
func TestCrashDumpKeyCannotBeOpened(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file permissions do not stop this user")
	}
	root := t.TempDir()
	write(t, root, map[string]string{"etc/rc.conf": "dumpon_flags=\"-k /public.pem\"\n", "public.pem": "x"})
	if err := os.Chmod(filepath.Join(root, "public.pem"), 0); err != nil {
		t.Fatal(err)
	}
	if key, err := readCrashDumps(root); err != nil || key == nil || key.NotRead != whyNotOpened(os.ErrPermission) {
		t.Errorf("got %+v, %v", key, err)
	}
}
