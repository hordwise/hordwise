package signingkeys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/signingreport"
)

// writeFiles puts files in a folder that stands for a machine's disk.
func writeFiles(t *testing.T, files map[string]string) (root string) {
	t.Helper()
	root = t.TempDir()
	for path, data := range files {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, path), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const acceptAll = `{"default":[{"type":"insecureAcceptAnything"}]}`

// TestImagePolicyInForce checks which of the files is read: the administrator's hides the
// distribution's, and a user's own is listed beside them.
func TestImagePolicyInForce(t *testing.T) {
	for _, test := range []struct {
		name, system, want string
		files              []string
	}{
		{"none", "linux", "", nil},
		{"distribution's", "linux", "/usr/share/containers/policy.json ", []string{"usr/share/containers/policy.json"}},
		{"administrator's", "linux", "/etc/containers/policy.json ",
			[]string{"usr/share/containers/policy.json", "etc/containers/policy.json"}},
		{"users'", "linux", "/etc/containers/policy.json , /root/.config/containers/policy.json root, /home/ann/.config/containers/policy.json ann",
			[]string{"etc/containers/policy.json", "root/.config/containers/policy.json", "home/ann/.config/containers/policy.json"}},
		{"FreeBSD", "freebsd", "/usr/local/etc/containers/policy.json ",
			[]string{"usr/local/etc/containers/policy.json", "usr/local/share/containers/policy.json", "etc/containers/policy.json"}},
	} {
		files := map[string]string{}
		for _, file := range test.files {
			files[file] = acceptAll
		}
		got := []string{}
		if found := ReadImageSigning(writeFiles(t, files), test.system, time.Now()); found != nil {
			for _, p := range found.Policies {
				got = append(got, p.File+" "+p.User)
				if p.OtherRegistries != signingreport.ImagesUnsigned || p.NotRead != "" {
					t.Errorf("%s: %+v", test.name, p)
				}
			}
		}
		if strings.Join(got, ", ") != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
	}
}

// publicPEM is a public key as Sigstore's tools write it.
func publicPEM(t testing.TB, public any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// TestImageKeys has a policy with every kind of key, and checks what each is found to be.
func TestImageKeys(t *testing.T) {
	now := time.Now()
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	authority := func(name string, until time.Time) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testCertificate(t, name, until)}))
	}
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	encoded := func(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }

	root := writeFiles(t, map[string]string{
		"etc/containers/policy.json": fmt.Sprintf(`{
			"default": [{"type": "reject"}],
			"transports": {
				"docker": {
					"a.example": [{"type": "sigstoreSigned", "keyPath": "/keys/a.pub", "rekorPublicKeyPath": "/keys/log.pub"}],
					"b.example": [{"type": "sigstoreSigned", "keyPaths": ["/keys/a.pub", "/keys/copy-of-a.pub"]}],
					"c.example": [{"type": "insecureAcceptAnything"}, {"type": "sigstoreSigned", "keyData": %q}],
					"fulcio.example": [{"type": "sigstoreSigned", "fulcio": {"caPath": "/keys/fulcio.pem", "oidcIssuer": "x", "subjectEmail": "private@example.com"}, "rekorPublicKeyDatas": [%q]}],
					"gpg.example": [{"type": "signedBy", "keyType": "GPGKeys", "keyPath": "/keys/vendor.gpg"}],
					"missing.example": [{"type": "sigstoreSigned", "keyPath": "/keys/missing.pub"}],
					"never.example": [{"type": "reject"}, {"type": "sigstoreSigned", "keyPath": "/keys/not-used.pub"}],
					"open.example": [{"type": "insecureAcceptAnything"}],
					"pki.example": [{"type": "sigstoreSigned", "pki": {"caRootsPath": "/keys/roots.pem", "caIntermediatesData": %q}}],
					"relative.example": [{"type": "sigstoreSigned", "keyPath": "keys/a.pub"}]
				},
				"docker-daemon": {"": [{"type": "insecureAcceptAnything"}]}
			}}`, encoded(publicPEM(t, &rsaKey.PublicKey)), encoded(publicPEM(t, &p384.PublicKey)), encoded(authority("Intermediate", future))),
		"home/ann/.config/containers/policy.json": `{"default": [{"type": "sigstoreSigned", "keyPath": "/keys/a.pub"}]}`,
		"keys/a.pub":         "Words before the key, as Red Hat has.\n" + publicPEM(t, &p256.PublicKey),
		"keys/copy-of-a.pub": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: mustMarshal(t, &p256.PublicKey)})),
		"keys/log.pub":       publicPEM(t, &p384.PublicKey),
		"keys/fulcio.pem":    authority("Old Fulcio", past),
		"keys/roots.pem":     "not PEM\n" + authority("Old Root", past) + authority("Root", future),
		"keys/vendor.gpg":    string(readTestFile(t, "rsa-with-subkeys.gpg")),
	})
	found := ReadImageSigning(root, "linux", now)

	got := map[string]string{}
	for _, k := range found.Keys {
		places := []string{}
		for _, s := range k.TrustedBy {
			place := s.File + " for " + strings.Join(s.Registries, "+")
			if s.User != "" {
				place += " user " + s.User
			}
			places = append(places, place)
		}
		name := k.Use + " " + strings.Join(places, ", ")
		got[name] = fmt.Sprintf("%s %d %s expired=%v", k.Algorithm, k.Bits, k.Name, k.Expired)
		if k.Algorithm == "" {
			got[name] = k.NotRead
		} else if k.Fingerprint == "" {
			t.Errorf("%s: no fingerprint", name)
		}
	}
	inline := "key written in /etc/containers/policy.json for "
	for name, want := range map[string]string{
		// One key in two files, for two registries and for a user's every registry.
		"image signatures /keys/a.pub for a.example+b.example, /keys/copy-of-a.pub for b.example, /keys/a.pub for any other registry user ann": "ECDSA 256  expired=false",
		"image signatures " + inline + "c.example":                                    "RSA 2048  expired=false",
		"log of signatures /keys/log.pub for a.example, " + inline + "fulcio.example": "ECDSA 384  expired=false",
		// What Fulcio's authority signed in time still counts; another authority's does not.
		"certificate authority, Fulcio /keys/fulcio.pem for fulcio.example": "ECDSA 256 CN=Old Fulcio expired=false",
		"certificate authority /keys/roots.pem for pki.example":             "",
		"certificate authority " + inline + "pki.example":                   "ECDSA 256 CN=Intermediate expired=false",
		"image signatures /keys/missing.pub for missing.example":            "images that need it are refused, as the file is missing",
		"image signatures keys/a.pub for relative.example":                  "not read, as its path depends on the folder that the program is started in",
	} {
		if have, ok := got[name]; !ok || (want != "" && have != want) {
			t.Errorf("%s:\n got %q\nwant %q", name, have, want)
		}
	}
	expired, openPGP := []string{}, 0
	for _, k := range found.Keys {
		if k.Expired {
			expired = append(expired, k.Name)
		}
		if strings.HasPrefix(k.TrustedBy[0].File, "/keys/vendor.gpg") {
			openPGP++
		}
		if k.TrustedBy[0].File == "/keys/not-used.pub" {
			t.Error("the key of a registry that is always refused is listed")
		}
	}
	if len(expired) != 1 || expired[0] != "CN=Old Root" || openPGP == 0 {
		t.Errorf("expired %q, %d OpenPGP keys; all: %q", expired, openPGP, got)
	}

	machine := found.Policies[0]
	if machine.OtherRegistries != signingreport.ImagesRefused || strings.Join(machine.UnsignedRegistries, ",") != "open.example" ||
		strings.Join(machine.RefusedRegistries, ",") != "never.example" {
		t.Errorf("the machine's policy: %+v", machine)
	}
	if ann := found.Policies[1]; ann.User != "ann" || ann.OtherRegistries != signingreport.ImagesSigned {
		t.Errorf("the user's policy: %+v", ann)
	}
	if strings.Contains(fmt.Sprintf("%+v", found), "private@example.com") {
		t.Error("a signer's e-mail address is kept")
	}
}

func mustMarshal(t *testing.T, public any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestSigstoreKeyForms reads the older form of an RSA key as the same key as the usual form.
func TestSigstoreKeyForms(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	usual, err := sigstoreKey([]byte(publicPEM(t, &key.PublicKey)), signingreport.UseImages)
	if err != nil {
		t.Fatal(err)
	}
	older, err := sigstoreKey(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)}), signingreport.UseImages)
	if err != nil || older[0].Fingerprint != usual[0].Fingerprint || older[0].Bits != 2048 {
		t.Errorf("%+v, want %+v (%v)", older, usual, err)
	}
	if _, err := sigstoreKey([]byte("no key"), signingreport.UseImages); err == nil {
		t.Error("no key: no error")
	}
}

// TestImagePolicyErrors has files that Podman refuses too: the report says why.
func TestImagePolicyErrors(t *testing.T) {
	for _, text := range []string{``, `{`, `{}`, `[]`, `{"default":[]}`, `{"default":[{"type":"other"}]}`,
		`{"default":[{"type":"reject"}],"transports":{"docker":{"a.example":[]}}}`,
		`{"default":[{"type":"signedBy","keyData":"not base64!"}]}`} {
		found := ReadImageSigning(writeFiles(t, map[string]string{"etc/containers/policy.json": text}), "linux", time.Now())
		if found == nil || len(found.Policies) != 1 || found.Policies[0].NotRead == "" || len(found.Keys) != 0 {
			t.Errorf("%s: %+v", text, found)
		}
	}
}

// TestDockerDefault has a default of its own for registries, which the general one does not
// change.
func TestDockerDefault(t *testing.T) {
	scopes, err := parseImagePolicy([]byte(`{"default":[{"type":"reject"}],"transports":{"docker":{"":[{"type":"insecureAcceptAnything"}]}}}`))
	if err != nil || len(scopes) != 2 {
		t.Fatalf("%+v, %v", scopes, err)
	}
	if first := scopes[0]; !first.decidesOthers || first.outcome() != signingreport.ImagesUnsigned {
		t.Errorf("registries: %+v", first)
	}
	if second := scopes[1]; second.decidesOthers || second.registry {
		t.Errorf("the rest: %+v", second)
	}
}
