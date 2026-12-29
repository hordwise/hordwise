package libraries

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
)

// The reason a built-in TLS library has no ML-KEM: for rustls it names what
// the program's cryptography library means, and otherwise says no more.
func TestNoMLKEM(t *testing.T) {
	for with, want := range map[string]string{
		"ring 0.17.14":    "no ML-KEM, as it was built with the ring cryptography library (0.17.14), which has none",
		"ring":            "no ML-KEM, as it was built with the ring cryptography library, which has none",
		"aws-lc-rs 1.0.0": "no ML-KEM, as this version of rustls is too old to offer it",
		"":                "no ML-KEM",
	} {
		if got := noMLKEM(softwarereport.Library{LibraryEvidence: softwarereport.LibraryEvidence{BuiltWith: []string{with}}}); got != want {
			t.Errorf("noMLKEM(%q) = %q, want %q", with, got, want)
		}
	}
}
