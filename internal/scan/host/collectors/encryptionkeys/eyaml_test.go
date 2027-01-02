package encryptionkeys

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/certfiles"
)

// TestEyamlKeys: the keys are found by their usual names, and by the names in the settings.
func TestEyamlKeys(t *testing.T) {
	server, other, team := newBackupPEM(t, 2048), newBackupPEM(t, 3072), newBackupPEM(t, 4096)
	root := t.TempDir()
	write(t, root, map[string]string{
		"etc/puppetlabs/puppet/eyaml/private_key.pkcs7.pem": server.private,
		"etc/puppetlabs/puppet/eyaml/public_key.pkcs7.pem":  server.certificate,
		"etc/puppetlabs/puppet/hiera.yaml": `---
version: 5
hierarchy:
  - name: "Secrets"
    lookup_key: eyaml_lookup_key
    options:
      password: ` + secret + `
      pkcs7_private_key: /etc/puppetlabs/puppet/eyaml/private_key.pkcs7.pem
      pkcs7_public_key:  /etc/puppetlabs/puppet/eyaml/public_key.pkcs7.pem
  - name: "Other secrets"
    options:
      pkcs7_private_key: "/srv/eyaml/other.pem" # the old one
      pkcs7_public_key: "/srv/eyaml/other-public.pem"
`,
		"srv/eyaml/other.pem":        other.private,
		"srv/eyaml/other-public.pem": other.certificate,
		// A workstation can only encrypt. Its settings name the server's private key too.
		"home/bob/.eyaml/config.yaml":                "pkcs7_public_key: '/home/bob/team.pem'\npkcs7_private_key: '/gone/private_key.pkcs7.pem'\n",
		"home/bob/team.pem":                          team.public,
		"home/bob/control-repo/public_key.pkcs7.pem": team.certificate,
		// These name nothing on this machine.
		"srv/repo/hiera.yaml": ":eyaml:\n  :pkcs7_private_key: ./keys/a.pem\n  :pkcs7_public_key: /etc/%{environment}/b.pem\n",
	})
	got := []string{}
	for _, k := range scanned(t, root) {
		got = append(got, fmt.Sprintf("%s|%s|%s|%s %d|%s|%v|%s", k.File, k.Owner, k.Program, k.Algorithm, k.Bits, k.Use, k.PublicOnly, k.NotRead))
	}
	want := []string{
		"/etc/puppetlabs/puppet/eyaml/private_key.pkcs7.pem|machine|hiera-eyaml|RSA 2048|encryption|false|",
		"/home/bob/control-repo/public_key.pkcs7.pem|" + homeOwner("bob") + "|hiera-eyaml|RSA 4096|encryption|true|",
		"/home/bob/team.pem|" + homeOwner("bob") + "|hiera-eyaml|RSA 4096|encryption|true|",
		"/srv/eyaml/other.pem|machine|hiera-eyaml|RSA 3072|encryption|false|",
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestEyamlCertificateFilesAgree: neither half is listed again as proof of identity, and a copy of
// the certificate is judged by what it protects, whatever the settings say of the two.
func TestEyamlCertificateFilesAgree(t *testing.T) {
	keys := newBackupPEM(t, 2048)
	for name, settings := range map[string]string{
		"no settings":             "",
		"both":                    "pkcs7_private_key: /etc/eyaml/private_key.pkcs7.pem\npkcs7_public_key: /etc/eyaml/public_key.pkcs7.pem\n",
		"only the private one":    "pkcs7_private_key: /etc/eyaml/private_key.pkcs7.pem\n",
		"paths written otherwise": "pkcs7_private_key: /etc//eyaml/private_key.pkcs7.pem\npkcs7_public_key: /etc/eyaml/../eyaml/public_key.pkcs7.pem\n",
	} {
		root := t.TempDir()
		files := map[string]string{
			"etc/eyaml/private_key.pkcs7.pem": keys.private,
			"etc/eyaml/public_key.pkcs7.pem":  keys.certificate,
			"srv/copy.pem":                    keys.certificate,
			"etc/hiera.yaml":                  settings,
		}
		write(t, root, files)
		report, work := &machinereport.Report{}, collecting.NewWorkspace()
		for file := range files {
			if isEyamlSettings("/" + file) {
				work.Note(eyamlTopic, "/"+file)
				continue
			}
			work.Note(certfiles.FileTopic, "/"+file)
			if isBackupKey("/" + file) {
				work.Note(backupTopic, "/"+file)
			}
		}
		Collector{}.Collect(report, root, work)
		certfiles.Collector{}.Collect(report, root, work)
		if len(report.EncryptionKeys) != 1 || len(report.KeyFiles) != 0 {
			t.Errorf("%s: keys %+v, private key files %+v", name, report.EncryptionKeys, report.KeyFiles)
		}
		if len(report.CertificateFiles) != 1 || report.CertificateFiles[0].Path != "/srv/copy.pem" || !report.CertificateFiles[0].ProtectsData() {
			t.Errorf("%s: certificate files %+v", name, report.CertificateFiles)
		}
	}
}

func TestEyamlSettings(t *testing.T) {
	for text, want := range map[string]string{
		"pkcs7_private_key: /a\npkcs7_public_key: /b\n":      "[{/a /b}]",
		":eyaml:\n  :pkcs7_private_key: \"/a b\" # note\n":   "[{/a b }]",
		"\"pkcs7_public_key\": '/b'":                         "[{ /b}]",
		"- pkcs7_public_key: /b#c # d\r\n":                   "[{ /b#c}]",
		"pkcs7_private_key: /a\npkcs7_private_key: /c\n":     "[{/a } {/c }]",
		"# pkcs7_private_key: /a\n":                          "[]",
		"pkcs7_private_key_env_var: KEY\n":                   "[]",
		"my_pkcs7_private_key: /a\nname: pkcs7_private_key:": "[]",
		"pkcs7_private_key:\n  /a\n":                         "[]",
		"pkcs7_private_key: ''\n":                            "[]",
		"pkcs7_private_key\n: /a":                            "[]",
		"":                                                   "[]",
	} {
		if got := fmt.Sprint(parseEyaml(strings.NewReader(text))); got != want {
			t.Errorf("%q: got %s, want %s", text, got, want)
		}
	}
}

// FuzzEyamlSettings: whatever the file holds, what is given is short, and not empty.
func FuzzEyamlSettings(f *testing.F) {
	f.Add("a: b\n:pkcs7_private_key: \"/a\"\npkcs7_public_key: /b # c\n")
	f.Fuzz(func(t *testing.T, text string) {
		all := parseEyaml(strings.NewReader(text))
		if len(all) > maxMasterKeys+1 {
			t.Errorf("%d settings", len(all))
		}
		for _, s := range all {
			if s == (eyamlSettings{}) || len(s.private) > maxSettingValue || len(s.public) > maxSettingValue || strings.ContainsAny(s.private+s.public, "\n") {
				t.Errorf("got %q", s)
			}
		}
	})
}
