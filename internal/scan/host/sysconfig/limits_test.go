package sysconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Three files that each include all three would be read 3^16 times.
func TestSSHFilesThatIncludeEachOther(t *testing.T) {
	root := t.TempDir()
	folder := filepath.Join(root, "etc", "ssh")
	if err := os.MkdirAll(filepath.Join(folder, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"main", "d/a.conf", "d/b.conf", "d/c.conf"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte("Include /etc/ssh/d/*.conf\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	server := ReadSSHDConfig(root, "/etc/ssh/main")
	client := ReadSSHClientConfig(root, "/etc/ssh/main")
	if server == nil || client == nil || server.Unreadable == "" || client.Unreadable == "" {
		t.Fatalf("the rest is not said to be unread: %+v, %+v", server, client)
	}
	if len(server.Files) > maxSSHFiles || len(client.Files) > maxSSHFiles {
		t.Errorf("%d and %d files", len(server.Files), len(client.Files))
	}
}

// Each value is long and under its own limit, and they are short to write.
func TestOpenSSLValuesTogether(t *testing.T) {
	text := "a = " + strings.Repeat("x", 30_000) + "\n"
	for i := range 2_000 {
		text += "b" + strings.Repeat("c", i%50) + string(rune('a'+i%26)) + " = $a$a\n"
	}
	r := &openSSLReader{files: noFiles{}, config: &OpenSSLConfig{}, sections: map[string]map[string]openSSLValue{"": {}}}
	r.read("f", text, place{})
	if r.expanded == 0 || r.expanded > maxOpenSSLValues {
		t.Errorf("%d bytes", r.expanded)
	}
}
