package encryptionkeys

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// watched gives a file's bytes, and fails the test if the reading reaches the secret.
type watched struct {
	t    *testing.T
	text string
	at   int
}

func (w *watched) ReadByte() (byte, error) {
	if w.at >= len(w.text) {
		return 0, errors.New("the end")
	}
	if strings.HasPrefix(w.text[w.at:], secret) {
		w.t.Errorf("the secret was read, after %q", w.text[max(0, w.at-60):w.at])
	}
	w.at++
	return w.text[w.at-1], nil
}

// TestStopsBeforeTheSecret, with every kind of real key, and in the older form too.
func TestStopsBeforeTheSecret(t *testing.T) {
	files, err := filepath.Glob("testdata/*/private-keys-v1.d/*.key")
	if err != nil || len(files) < 20 {
		t.Fatalf("%d files: %v", len(files), err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		key, err := parseGnuPG(&watched{t: t, text: string(data)})
		if err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		older, err := parseGnuPG(&watched{t: t, text: olderForm(t, string(data))})
		if older.link = key.link; err != nil || fmt.Sprint(older) != fmt.Sprint(key) { // the older form has no links
			t.Errorf("%s: the older form gave %v %v", file, older, err)
		}
	}
}

// olderForm writes a key's list with the length before each word, and no lines before the list.
func olderForm(t *testing.T, text string) string {
	t.Helper()
	_, list, found := strings.Cut(text, "Key: ")
	if !found {
		t.Fatal("no key")
	}
	list, _, _ = strings.Cut(list, "("+secret)
	out := strings.Builder{}
	reader := &listReader{data: &unfolded{data: strings.NewReader(list)}}
	for token := reader.next(); !reader.failed; token = reader.next() {
		if token == "(" || token == ")" {
			out.WriteString(token)
		} else {
			fmt.Fprintf(&out, "%d:%s", len(token), token)
		}
	}
	return out.String() + "(" + secret
}

func TestParseGnuPG(t *testing.T) {
	for text, want := range map[string]string{
		"Key: (shadowed-private-key (rsa (n #00" + strings.Repeat("FF", 256) + "#)(e #010001#)(shadowed t1-v1 (" + secret: "RSA 2048",
		"# a comment\nLabel: Somebody\n  else\nlink: ab\nKEY:\n (private-key (ecc (curve \"NIST P-256\")(d " + secret:     "EC 0 P-256 AB", // no point: the secret comes next
		"(11:private-key(3:dsa(1:p":                                 "signing 0",
		"Key: (private-key (ecc (curve Ed448)(q #01#)(d #" + secret: "signing 0",
	} {
		key, err := parseGnuPG(&watched{t: t, text: text})
		if got := strings.TrimSpace(strings.Join(strings.Fields(fmt.Sprintf("%s %d %s %s", key.algorithm, key.bits, key.curve, key.link)), " ")); err != nil || got != want {
			t.Errorf("%.60q: got %q, %v", text, got, err)
		}
	}
	for _, text := range []string{"", "\n\n", "Created: 1\n", "Key: ", "Key: x", "Key: (", "(", "(99999999999999999999:", "(x)", "Key: (public-key (rsa (n #01#)))",
		"Key: (private-key rsa)", "Key: (private-key (rsa (d #" + secret, "Key: (private-key (rsa (n #0", "Key: (private-key (rsa (n #zz#)", "Key: (private-key (rsa (n #00#)",
		"Key: (private-key (new1 (p #01#)", "Key: (private-key (ecc (curve SM2)", `Key: (private-key (ecc (curve "a\x00")`, "Key: (private-key (ecc (flags x)", strings.Repeat("a", 1<<15)} {
		if key, err := parseGnuPG(&watched{t: t, text: text}); err == nil || strings.Contains(err.Error(), "#") {
			t.Errorf("%.60q: got %+v, %v", text, key, err)
		}
	}
}

// TestLinesBreakInsideWords: GnuPG breaks its lines by length alone, wherever that falls.
func TestLinesBreakInsideWords(t *testing.T) {
	const key = `(private-key (ecc (curve "NIST P-256")(q #0401#)(d #`
	for at := range key {
		got, err := parseGnuPG(&watched{t: t, text: "Key: " + key[:at] + "\n " + key[at:] + secret})
		if err != nil || got.curve != "P-256" || string(got.public) != "\x04\x01" {
			t.Errorf("broken at %d: %+v, %v", at, got, err)
		}
	}
	// The next line is another value's.
	if got, err := parseGnuPG(&watched{t: t, text: "Key: (private-key\nLabel: (rsa (n #01#"}); err == nil {
		t.Errorf("went on in the next value: %+v", got)
	}
}

func FuzzParseGnuPG(f *testing.F) {
	files, _ := filepath.Glob("testdata/*/private-keys-v1.d/*.key")
	for _, file := range files {
		if data, err := os.ReadFile(file); err == nil {
			f.Add(data)
		}
	}
	f.Add([]byte("(21:protected-private-key(3:rsa(1:n3:abc)(1:e3:\x01\x00\x01)"))
	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := parseGnuPG(bytes.NewReader(data))
		if (key.algorithm == "") != (err != nil) {
			t.Errorf("neither read nor refused: %+v, %v", key, err)
		}
	})
}

func FuzzParseAge(f *testing.F) {
	for _, text := range []string{"# x\nAGE-SECRET-KEY-1A\n", "AGE-SECRET-KEY-PQ-1A", "AGE-PLUGIN-X-1", "AGE-", "\r\n\n"} {
		f.Add([]byte(text))
	}
	shown := regexp.MustCompile(`^[a-zA-Z0-9 ,+-]*$`)
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, key := range parseAge(bytes.NewReader(data)) {
			if (key.algorithm == "") == (key.notRead == "") || key.line < 1 || !shown.MatchString(key.notRead) {
				t.Errorf("got %+v", key)
			}
		}
	})
}

// TestAgeNames: the names that a file of age's keys usually has, in any case.
func TestAgeNames(t *testing.T) {
	for path, want := range map[string]bool{
		"/var/lib/sops-nix/key.txt": true, "/var/lib/sops-nix/pq-key.txt": true, "/home/ann/.age-key.txt": true, "/srv/Flux.AgeKey": true,
		"/home/ann/IDENTITIES": true, "/home/ann/monkey.txt": false, "/home/ann/age": false, "/home/ann/key.txt.old": false,
	} {
		if mayBeAgeKeys(path) != want {
			t.Errorf("%s: %v", path, !want)
		}
	}
}
