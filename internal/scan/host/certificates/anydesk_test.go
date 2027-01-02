package certificates

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// anyDeskFile is a settings file as AnyDesk 8.1.1 writes it. The key is no key: nothing decodes it.
func anyDeskFile(certificate []byte) []byte {
	line := func(text string) string { return strings.ReplaceAll(text, "\n", `\n`) }
	return []byte("ad.anynet.cert=" + line(string(certificate)) + "\n" +
		"ad.anynet.pkey=" + line("-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n") + "\n")
}

func TestAnyDesk(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/anydesk/service.conf", anyDeskFile(certPEM(t, "AnyDesk Client", false)))
	// A customised version, whose file has no key.
	certificate, _, _ := strings.Cut(string(anyDeskFile(certPEM(t, "AnyDesk Client", false))), "ad.anynet.pkey")
	write(t, root, "/etc/anydesk_ad_1a2b/service.conf", []byte(certificate))
	write(t, root, "/etc/anydesk_ad_new/service.conf", []byte("ad.other=1\n")) // not started yet
	write(t, root, "/etc/anydesk_ad_bad/service.conf", []byte("ad.anynet.cert=nonsense\n"))

	result := ReadFiles(root, nil)
	if len(result.Certificates) != 2 || len(result.NotRead) != 0 {
		t.Fatalf("got %+v, not read %+v", result.Certificates, result.NotRead)
	}
	first, second := result.Certificates[0], result.Certificates[1]
	if first.Store != "/etc/anydesk/service.conf" || first.Key != KeyFile || first.Provider != first.Store || first.Certificate.Subject.CommonName != "AnyDesk Client" {
		t.Errorf("got %+v", first)
	}
	if len(first.Services) != 1 || first.Services[0].Service != "AnyDesk" {
		t.Errorf("services %+v", first.Services)
	}
	if second.Store != "/etc/anydesk_ad_1a2b/service.conf" || second.Key != KeyNotNamed || second.Provider != "" {
		t.Errorf("got %+v", second)
	}
	if len(result.Problems) != 1 || !strings.Contains(result.Problems[0], "/etc/anydesk_ad_bad/service.conf") {
		t.Errorf("problems %q", result.Problems)
	}
}

// TestAnyDeskOnWindows: the folders are in the one for programs' data, and the paths are written as Windows does.
func TestAnyDeskOnWindows(t *testing.T) {
	programData := t.TempDir()
	write(t, programData, "AnyDesk/service.conf", anyDeskFile(certPEM(t, "AnyDesk Client", false)))
	write(t, programData, "AnyDesk/ad_1a2b_msi/service.conf", anyDeskFile(certPEM(t, "AnyDesk Client", false)))
	result := &Result{}
	result.addAnyDesk("", anyDeskWindowsFolders(programData))
	if len(result.Certificates) != 2 || result.Certificates[0].Store != filepath.Join(programData, "AnyDesk", "service.conf") ||
		result.Certificates[1].Provider != filepath.Join(programData, "AnyDesk", "ad_1a2b_msi", "service.conf") {
		t.Errorf("got %+v", result.Certificates)
	}
}

// TestAnyDeskNotAllowed: a file that only root can read is reported, not passed over.
func TestAnyDeskNotAllowed(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file modes stop nobody here")
	}
	root := t.TempDir()
	write(t, root, "/etc/anydesk/service.conf", anyDeskFile(certPEM(t, "AnyDesk Client", false)))
	if err := os.Chmod(filepath.Join(root, "etc", "anydesk", "service.conf"), 0); err != nil {
		t.Fatal(err)
	}
	result := ReadFiles(root, nil)
	if len(result.Certificates) != 0 || len(result.NotRead) != 1 || !result.NotRead[0].Refused {
		t.Errorf("got %+v, not read %+v", result.Certificates, result.NotRead)
	}
}

// FuzzAnyDesk checks that no settings file makes the reading crash, and that the key is never taken
// for the certificate.
func FuzzAnyDesk(f *testing.F) {
	f.Add(string(anyDeskFile(certPEM(f, "AnyDesk Client", false))))
	f.Add("ad.anynet.cert=\nad.anynet.pkey")
	f.Fuzz(func(t *testing.T, text string) {
		certificate, _ := anyDeskValues(text)
		if certificate != "" && !strings.Contains(text, "ad.anynet.cert") {
			t.Errorf("a certificate from %q", text)
		}
	})
}
