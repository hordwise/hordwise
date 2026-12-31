package signingkeys

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/signingreport"
)

// TestSameKeys: a key in two keyrings is one key. Keys that only share a name are not, nor
// are those with no identifier to tell by.
func TestSameKeys(t *testing.T) {
	keys := []signingreport.KernelKey{
		{Keyring: ".builtin_trusted_keys", Name: "kernel", KeyID: "a", Algorithm: "RSA"},
		{Keyring: ".builtin_trusted_keys", Name: "kernel", KeyID: "b", Algorithm: "RSA"},
		{Keyring: ".ima", Name: "kernel", KeyID: "a", Algorithm: "RSA"},
		{Keyring: ".platform", Name: "none"},
		{Keyring: ".machine", Name: "none"},
	}
	got := sameKeys(keys)
	if len(got) != 4 || len(got[0]) != 2 || got[0][1].Keyring != ".ima" {
		t.Errorf("got %+v", got)
	}
}

// TestAddedBy: an identifier with no name is said to be not known.
func TestAddedBy(t *testing.T) {
	for owner, want := range map[string]string{
		"": "", "Microsoft": "Microsoft",
		"a0baa8a3-041d-48a8-bc87-c36d121b5e3d": "not known (a0baa8a3-041d-48a8-bc87-c36d121b5e3d)",
	} {
		if got := addedBy(owner); got != want {
			t.Errorf("%q: got %q, want %q", owner, got, want)
		}
	}
}
