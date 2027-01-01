package output

import "testing"

func TestSafeCell(t *testing.T) {
	for text, want := range map[string]string{
		"=1+1": "'=1+1", "-x": "'-x", "web;=1+1": "web;'=1+1", "web; =1+1": "web; '=1+1", "a\t@x": "a\t'@x", "\uff1d1": "'\uff1d1",
		"RSA-2048; ECDSA P-256": "RSA-2048; ECDSA P-256", "a=b": "a=b", "": "", "2026-12-31": "2026-12-31",
	} {
		if got := safeCell(text); got != want {
			t.Errorf("safeCell(%q) = %q, want %q", text, got, want)
		}
	}
}
