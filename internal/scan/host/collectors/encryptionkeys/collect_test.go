package encryptionkeys

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
)

// The files in testdata are throwaway keys that GnuPG made for people of example.test
// (2027-01-01). Their secret parts were cut out, and this was put there in place of them: it must
// never be read.
const secret = "THE-SECRET-PART"

// noting is the disk search, as far as this collector needs it.
type noting struct{ work *collecting.Workspace }

func (n noting) Note(topic collecting.Topic, path string) { n.work.Note(topic, path) }
func (noting) Unreadable()                                {}

// scanned finds and reads the keys of a machine whose files are under root.
func scanned(t *testing.T, root string) []encryptionkeyreport.Key {
	t.Helper()
	report, work := &machinereport.Report{}, collecting.NewWorkspace()
	search := Collector{}.Search(report, root, noting{work})
	err := filepath.WalkDir(root, func(full string, entry fs.DirEntry, err error) error {
		if err == nil {
			path := "/" + filepath.ToSlash(strings.TrimPrefix(strings.TrimPrefix(full, root), string(filepath.Separator)))
			search.Inspect(path, full, entry)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	search.Finish()
	Collector{}.Collect(report, root, work)
	if len(report.Problems) > 0 {
		t.Errorf("problems: %q", report.Problems)
	}
	text, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	// What a domain's key is for has the word in it.
	checked := strings.ReplaceAll(string(text), encryptionkeyreport.UseSavedSecrets, "")
	if strings.Contains(checked, secret) || regexp.MustCompile(`(?i)example\.test|secret`).MatchString(checked) {
		t.Errorf("a secret, a name or an address is in the report: %s", text)
	}
	return report.EncryptionKeys
}

// write puts files under a folder that stands for the root of a machine.
func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// described lists keys as "RSA 3072 bits, encryption", sorted.
func described(keys []encryptionkeyreport.Key) []string {
	texts := []string{}
	for _, k := range keys {
		text := certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve) + ", " + k.Use
		if k.NotRead != "" {
			text = "not read: " + k.NotRead
		}
		texts = append(texts, text)
	}
	slices.Sort(texts)
	return texts
}

// homeOwner is who a file in /home/NAME or /Users/NAME belongs to. Windows has its users' in C:\Users,
// so that these, without a drive, are ordinary folders there.
func homeOwner(name string) string {
	if runtime.GOOS == "windows" {
		return "machine"
	}
	return "user " + name
}

// gnupgHome copies one of the folders in testdata to a user's home folder.
func gnupgHome(t *testing.T, name string) (root, home string) {
	t.Helper()
	root = t.TempDir()
	home = filepath.Join(root, "home", "alice", ".gnupg")
	if err := os.CopyFS(home, os.DirFS(filepath.Join("testdata", name))); err != nil {
		t.Fatal(err)
	}
	return root, home
}

// TestGnuPG: the keys that encrypt are listed, and those that only sign are not. An RSA key and a
// NIST curve key say which only in the file of public keys.
func TestGnuPG(t *testing.T) {
	old := []string{"ECDH P-384, encryption", "Elgamal 2048 bits, encryption", "RSA 3072 bits, encryption", "X25519, encryption"}
	oldAlone := []string{"ECDH P-256, not known", "ECDH P-384, not known", "Elgamal 2048 bits, encryption", "RSA 2048 bits, not known", "RSA 3072 bits, not known", "X25519, encryption"}
	for _, c := range []struct {
		folder        string
		want, without []string // with and without the file of public keys
	}{
		{"gnupg-2.2", old, oldAlone},
		{"gnupg-2.2-no-password", old, oldAlone},
		// The RSA key was made to sign and to certify.
		{"gnupg-2.4", []string{"X25519, encryption", "X25519, encryption"}, []string{"RSA 2048 bits, not known", "X25519, encryption", "X25519, encryption"}},
		// One more brainpool key signs.
		{"gnupg-2.5", []string{"ML-KEM-768+brainpoolP384r1, encryption", "X25519, encryption", "X25519, encryption"},
			[]string{"ECDH brainpoolP384r1, not known", "ML-KEM-768+brainpoolP384r1, encryption", "RSA 2048 bits, not known", "X25519, encryption", "X25519, encryption"}},
	} {
		root, home := gnupgHome(t, c.folder)
		keys := scanned(t, root)
		if got := described(keys); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q", c.folder, got)
		}
		for _, k := range keys {
			if k.Owner != homeOwner("alice") || k.Program != encryptionkeyreport.ProgramGnuPG || k.Line != 0 || len(k.Keygrip) != 40 ||
				k.File != "/home/alice/.gnupg/private-keys-v1.d/"+k.Keygrip+".key" {
				t.Errorf("%s: %+v", c.folder, k)
			}
		}
		if err := os.Remove(filepath.Join(home, "pubring.kbx")); err != nil {
			t.Fatal(err)
		}
		if got := described(scanned(t, root)); !slices.Equal(got, c.without) {
			t.Errorf("%s without public keys: got %q", c.folder, got)
		}
	}
}

// TestHalfOfAPostQuantumKey: one file of the pair may be gone, or may name a key that is not its
// other half.
func TestHalfOfAPostQuantumKey(t *testing.T) {
	const mlkem, classical = "Link: %s\nKey: (private-key (kyber1024 (p #01#)(s #" + secret, "Link: %s\nKey: (private-key (ecc (curve X448)(q #01#)(d #" + secret
	a, b := strings.Repeat("A", 40), strings.Repeat("B", 40)
	folder := "srv/build/private-keys-v1.d/"
	for name, c := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"both":           {map[string]string{a: strings.Replace(mlkem, "%s", b, 1), b: strings.Replace(classical, "%s", a, 1)}, []string{"ML-KEM-1024+X448, encryption"}},
		"one names it":   {map[string]string{a: strings.Replace(mlkem, "%s", "", 1), b: strings.Replace(classical, "%s", a, 1)}, []string{"ML-KEM-1024+X448, encryption"}},
		"only ML-KEM":    {map[string]string{a: strings.Replace(mlkem, "%s", b, 1)}, []string{"ML-KEM-1024, encryption"}},
		"only classical": {map[string]string{b: strings.Replace(classical, "%s", a, 1)}, []string{"X448, encryption"}},
		"names itself":   {map[string]string{b: strings.Replace(classical, "%s", b, 1)}, []string{"X448, encryption"}},
	} {
		root := t.TempDir()
		for grip, text := range c.files {
			write(t, root, map[string]string{folder + grip + ".key": text})
		}
		keys := scanned(t, root)
		if got := described(keys); !slices.Equal(got, c.want) || keys[0].Owner != "machine" {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestAge(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"home/bob/.config/sops/age/keys.txt": "# created: 2027-01-01T00:00:00Z\r\n# public key: age1x\r\nAGE-SECRET-KEY-1" + secret + "\r\n\r\nAGE-SECRET-KEY-PQ-1" + secret,
		"home/bob/key.txt":                   "AGE-PLUGIN-YUBIKEY-1" + secret + "\nAGE-NEW-KIND-1" + secret + "\n",
		"srv/flux/cluster.agekey":            "AGE-SECRET-KEY-1" + secret + "\n",
		// Not age's, left out by the folder, or not named as such a file.
		"home/bob/notes/key.txt":       "my " + secret + "\nAGE-SECRET-KEY-1" + secret + "\n",
		"home/bob/licence/keys.txt":    "AGE-" + secret,
		"home/bob/work/tests/keys.txt": "AGE-SECRET-KEY-1" + secret + "\n",
		"home/bob/other.txt":           "AGE-SECRET-KEY-1" + secret + "\n",
		"home/bob/empty/keys.txt":      "",
	})
	got := []string{}
	for _, k := range scanned(t, root) {
		got = append(got, strings.Join([]string{k.Item(), k.Owner, k.Program, k.Algorithm, k.Use, k.NotRead}, "|"))
	}
	bob := homeOwner("bob")
	want := []string{
		"/home/bob/.config/sops/age/keys.txt:3|" + bob + "|SOPS|X25519|encryption|",
		"/home/bob/.config/sops/age/keys.txt:5|" + bob + "|SOPS|ML-KEM-768+X25519|encryption|",
		"/home/bob/key.txt:1|" + bob + "|age|||it belongs to the age plugin yubikey, which decides the kind of key",
		"/home/bob/key.txt:2|" + bob + "|age|||it is a kind of age key that Hordwise does not know",
		"/srv/flux/cluster.agekey:1|machine|age|X25519|encryption|",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %s", strings.Join(got, "\n"))
	}
}

// TestContainersAreLeftOut, as the other key files of containers are.
func TestContainersAreLeftOut(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"var/lib/docker/overlay2/ab/diff/root/keys.txt": "AGE-SECRET-KEY-1\n"})
	if got := scanned(t, root); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestCannotBeOpened(t *testing.T) {
	if os.Getuid() <= 0 {
		t.Skip("needs a user who may not read every file")
	}
	root := t.TempDir()
	write(t, root, map[string]string{"home/a/sops/age/keys.txt": "", "home/a/key.txt": "", "home/a/private-keys-v1.d/AB.key": ""})
	for _, name := range []string{"home/a/sops/age/keys.txt", "home/a/key.txt", "home/a/private-keys-v1.d/AB.key"} {
		if err := os.Chmod(filepath.Join(root, name), 0); err != nil {
			t.Fatal(err)
		}
	}
	keys := scanned(t, root) // key.txt could be anything
	if len(keys) != 2 || !strings.HasPrefix(keys[0].NotRead, "only its owner or ") || !strings.HasPrefix(keys[1].NotRead, "only its owner or ") {
		t.Errorf("got %+v", keys)
	}
}
