package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/report/policyinfo"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// loadText loads a policy file with this text.
func loadText(t *testing.T, text string) (*Policy, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "p.json")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(file, list.All())
}

// distrusting is a policy that extends the built-in one and does not trust the
// names given (a JSON object's entries).
func distrusting(t *testing.T, entries string) *Policy {
	t.Helper()
	p, err := loadText(t, `{"name": "t", "extends": "standard", "readiness": {"do_not_trust": {`+entries+`}}}`)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestBuiltInPolicyTrustsEverything: without a policy file, the readiness
// answers are Hordwise's own. (Policy.with relies on it too.)
func TestBuiltInPolicyTrustsEverything(t *testing.T) {
	p := Default(list.All())
	if len(p.Readiness.DoNotTrust) != 0 || p.Trust().Stricter() || len(p.Info().DoNotTrust) != 0 {
		t.Error("the built-in policy does not trust something")
	}
}

// TestDoNotTrustNames: names are read loosely, kept in Hordwise's spelling,
// and reported with their reasons, with or without "extends".
func TestDoNotTrustNames(t *testing.T) {
	want := []policyinfo.Untrusted{{Name: "ML-KEM-512", Reason: "small"}, {Name: "ML-DSA", Reason: "b"}, {Name: "lattice", Reason: "a"}}
	for _, extends := range []string{`"extends": "standard", `, ""} {
		p, err := loadText(t, `{"name": "t", `+extends+`"readiness": {"do_not_trust": {"Lattice": "a", "ml_dsa": "b", "mlkem512": " small "}}}`)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Info().DoNotTrust; !reflect.DeepEqual(got, want) {
			t.Errorf("with %q: got %v, want %v", extends, got, want)
		}
		if p.Trust().HasKEM([]string{"ML-KEM-768"}) {
			t.Error("ML-KEM-768 still counts")
		}
	}
}

// TestDoNotTrustMistakes: a mistake in this section stops the program, as the
// answers would otherwise be better than its author meant.
func TestDoNotTrustMistakes(t *testing.T) {
	for section, want := range map[string]string{
		`{"do_not_trust": {"latice": "x"}}`:                  "not a post-quantum algorithm",
		`{"do_not_trust": {"X25519": "x"}}`:                  "not a post-quantum algorithm",
		`{"do_not_trust": {"X25519MLKEM768": "x"}}`:          "Name only the post-quantum one",
		`{"do_not_trust": {"ML-KEM": ""}}`:                   "needs a reason",
		`{"do_not_trust": {"ML-KEM": "x", "ml-kem": "y"}}`:   "Keep one",
		`{"do_not_trust": ["ML-KEM"]}`:                       `"readiness.do_not_trust" cannot be a list`,
		`{"also_trust": {"Kyber-draft": "it will be fine"}}`: "A policy has no field called", // stricter only
	} {
		if _, err := loadText(t, `{"name": "t", "extends": "standard", "readiness": `+section+`}`); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got error %v, want one with %q", section, err, want)
		}
	}
}

// TestDoNotTrustDecidesVerdicts: what is not trusted fails, whatever other
// rules say, and what is trusted is judged as before.
func TestDoNotTrustDecidesVerdicts(t *testing.T) {
	p, err := loadText(t, `{"name": "t", "extends": "standard", "readiness": {"do_not_trust": {"ML-KEM": "weak"}},
	  "primitives": {"ML-KEM-1024": {"classification": "compliant"}},
	  "algorithms": {"tls": {"X25519MLKEM768": {"classification": "compliant"}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		protocol, use, name string
		primitives          []string
		want                string
	}{
		{ProtocolTLS, UseKeyEstablishment, "X25519MLKEM768", []string{"X25519", "ML-KEM-768"}, "non-compliant X25519: quantum-vulnerable; ML-KEM-768: not trusted by the policy file: weak"},
		{ProtocolTLS, UseKeyEstablishment, "MLKEM1024", []string{"ML-KEM-1024"}, "non-compliant ML-KEM-1024: not trusted by the policy file: weak"},
		{ProtocolSSH, UseKeyEstablishment, "sntrup761x25519-sha512", []string{"sntrup761", "X25519"}, "compliant-not-preferred sntrup761: post-quantum, but not NIST-standardised"},
		{ProtocolMachine, "", "OpenSSL", []string{"OpenSSL-3.5-or-later"}, "non-compliant OpenSSL-3.5-or-later: not trusted by the policy file: weak"},
		{ProtocolMachine, "", "OpenSSL", []string{"OpenSSL-3.0-to-3.4"}, "non-compliant OpenSSL-3.0-to-3.4: no post-quantum key establishment"},
		{ProtocolMachine, "", "OpenSSH server", []string{"SSH-server-post-quantum"}, "compliant "}, // it still has sntrup761
	} {
		verdict := p.ClassifyAs(c.protocol, c.use, c.name, c.primitives)
		if got := verdict.Classification + " " + verdict.Reason(); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

// TestSoftwareThatPassesSaysWhatItRestsOn: every piece of software the
// built-in policy passes is in the catalogue's table of what it rests on.
// Without its entry, a policy that does not trust ML-KEM would still pass it.
func TestSoftwareThatPassesSaysWhatItRestsOn(t *testing.T) {
	p := Default(list.All())
	for _, primitive := range append(catalogue.AllPrimitives(), catalogue.SSHClientPQ) {
		if p.Classify(ProtocolMachine, "x", []string{primitive}).Classification != NonCompliant && len(catalogue.RestsOn(primitive)) == 0 {
			t.Errorf("the policy passes %q: say what it rests on in the catalogue (restsOn)", primitive)
		}
	}
}

// TestDoNotTrustUse: "policy check" lists an entry that no result needed.
func TestDoNotTrustUse(t *testing.T) {
	p := distrusting(t, `"ML-KEM": "x", "hash-based": "y"`)
	p.TrackUse()
	p.ClassifyAs(ProtocolTLS, UseKeyEstablishment, "MLKEM768", []string{"ML-KEM-768"})
	if got := p.UnusedRules(); !reflect.DeepEqual(got, []string{`hash-based, under "readiness", "do_not_trust"`}) {
		t.Errorf("got %v", got)
	}
}

// TestQuantumNoteAdvice: the note never recommends what is not trusted.
func TestQuantumNoteAdvice(t *testing.T) {
	for entries, want := range map[string]string{
		``:                               QuantumNote,
		`"lattice": "x"`:                 QuantumMeaning + " The policy trusts these replacements: SLH-DSA for signatures and certificates.",
		`"ML-DSA": "x"`:                  QuantumMeaning + " The policy trusts these replacements: ML-KEM for key establishment, and SLH-DSA for signatures and certificates.",
		`"lattice":"x","hash-based":"y"`: QuantumMeaning,
	} {
		if got := quantumNote(distrusting(t, entries).Trust()); got != want {
			t.Errorf("%s:\n got %s\nwant %s", entries, got, want)
		}
	}
}
