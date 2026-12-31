package cbom

import (
	"testing"

	"github.com/hordwise/hordwise/internal/subject"
)

func TestExactName(t *testing.T) {
	for _, c := range []struct{ name, exact, explanation string }{
		{"secp256r1 (P-256)", "secp256r1", "P-256"},
		{"ECP-384 (NIST P-384)", "ECP-384", "NIST P-384"},
		{"ecdsa_sha1 (legacy)", "ecdsa_sha1", "legacy"},
		{"ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, on any curve)", "ecdsa_secp256r1_sha256", "TLS 1.2: ECDSA with SHA-256, on any curve"},
		{"Identity (used with Ed25519/Ed448)", "Identity", "used with Ed25519/Ed448"},
		{"x25519", "x25519", ""},
		// These brackets say which algorithm it is.
		{"AES-CBC (256-bit key)", "AES-CBC (256-bit key)", ""},
		{"MLKEM768 (pre-standard number)", "MLKEM768 (pre-standard number)", ""},
		{"RSA with SHA-256 (RSA 2048 bits)", "RSA with SHA-256 (RSA 2048 bits)", ""},
		{"unknown (ID 7)", "unknown (ID 7)", ""},
		{"odd (legacy", "odd (legacy", ""},
	} {
		if exact, explanation := exactName(c.name); exact != c.exact || explanation != c.explanation {
			t.Errorf("%q: %q and %q", c.name, exact, explanation)
		}
	}
}

func TestWithoutSections(t *testing.T) {
	for sentence, want := range map[string]string{
		"Hordwise could not read some folders (see WHAT WAS SEARCHED). For a complete search, run Hordwise as root.":                    "Hordwise could not read some folders. For a complete search, run Hordwise as root.",
		"Hordwise could not read 1 certificate in Windows' certificate stores. The Windows certificate stores section gives the reason": "Hordwise could not read 1 certificate in Windows' certificate stores.",
		"A program can still ask for less. The Listening services section shows what this machine's services accepted.":                 "A program can still ask for less.",
		"Any WireGuard tunnels among them are missing from the VPN section. To include them, run Hordwise as root.":                     "Any WireGuard tunnels among them are missing. To include them, run Hordwise as root.",
		"The server closed the connection (see RFC 8446). The server may support others.":                                               "The server closed the connection (see RFC 8446). The server may support others.",
	} {
		if got := withoutSections(sentence); got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	}
}

func TestProtocolNameOn(t *testing.T) {
	if got := protocolNameOn("TLS 1.2", "a.example:443"); got != "TLS 1.2 on a.example:443" {
		t.Error(got)
	}
	if got := protocolNameOn("TLS 1.2"+offeredByClient, "client 10.0.0.7"); got != "TLS 1.2 offered by client 10.0.0.7" {
		t.Error(got)
	}
}

// TestEmptyPropertiesLeftOut: a property without a value says nothing.
func TestEmptyPropertiesLeftOut(t *testing.T) {
	got := toProperties([]subject.Property{{Name: "hordwise:source"}, {Name: "hordwise:path", Value: "/x"}})
	if len(got) != 1 || got[0] != (Property{"hordwise:path", "/x"}) {
		t.Errorf("got %v", got)
	}
}
