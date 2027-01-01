package java

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpandOnce(t *testing.T) {
	variables := map[string]string{"a": "${a}x", "java.home": "/opt/${java.home}"}
	for text, want := range map[string]string{"${a}": "${a}x", "${java.home}/conf": "/opt/${java.home}/conf", "x${b}y": "xy", "${open": "${open", "a}b": "a}b", "": ""} {
		if got := expand(text, variables); got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
}

// Each list includes the next a hundred times: 10^10 items in all.
func TestListsThatIncludeEachOther(t *testing.T) {
	values := map[string]string{}
	for i, name := range []string{"a", "b", "c", "d", "e"} {
		values[name] = strings.Repeat("include "+string(rune('b'+i))+",", 100)
	}
	values["f"] = "MD5"
	if got := inForce(values, "a"); len(got) == 0 || len(got) > maxListItems {
		t.Errorf("%d items", len(got))
	}
}

func TestSecurityFilesThatIncludeEachOther(t *testing.T) {
	folder := t.TempDir()
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(strings.Repeat("include a\ninclude b\n", 20)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &settings{values: map[string]string{}, includes: true}
	if err := s.load(func(path string) string { return path }, filepath.Join(folder, "a"), 0); err == nil || len(s.files) > maxSecurityFiles {
		t.Errorf("%d files, %v", len(s.files), err)
	}
}

func TestSearchReaderStops(t *testing.T) {
	text := append(bytes.Repeat([]byte{0}, 5000), "x25519 X25519MLKEM768"...)
	for left, want := range map[int64]bool{4000: false, 10_000: true} {
		if hybrid, classic := searchReader(bytes.NewReader(text), &left); hybrid != want || classic != want {
			t.Errorf("got %v and %v, want %v", hybrid, classic, want)
		}
		if (left > 0) != want {
			t.Errorf("%d left", left)
		}
	}
}
