package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/hordwise/hordwise/internal/subject/list"
)

// TestUnusedRules: rules of the file that decided nothing are listed; rules
// that decided something, and built-in ones added by "extends", are
// not.
func TestUnusedRules(t *testing.T) {
	file := filepath.Join(t.TempDir(), "p.json")
	text := `{"name": "t", "extends": "standard",
	  "primitives": {"P-256": {"classification": "non-compliant"}, "P-257": {"classification": "compliant-not-preferred"}},
	  "uses": {"certificate-authority": {"P-256": {"classification": "compliant-not-preferred"}}},
	  "algorithms": {"tls": {"NoSuchGroup": {"classification": "compliant-not-preferred"}, "Other": {"classification": "compliant-not-preferred"}}}}`
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(file, list.All())
	if err != nil {
		t.Fatal(err)
	}
	p.TrackUse()
	p.ClassifyAs(ProtocolTLS, UseEndEntity, "ecdsa", []string{"P-256"}) // the general P-256 rule
	p.ClassifyAs(ProtocolTLS, "", "NoSuchGroup", nil)                   // an algorithm rule
	p.ClassifyAs(ProtocolTLS, "", "x", []string{"SHA-256"})             // a built-in rule: never listed
	want := []string{`Other, under "algorithms", "tls"`, `P-256, under "uses", "certificate-authority"`, `P-257, under "primitives"`}
	if got := p.UnusedRules(); !reflect.DeepEqual(got, want) {
		t.Errorf("unused rules:\n got %v\nwant %v", got, want)
	}

	// A use rule that applies is used, and the general rule then is not.
	p.TrackUse()
	p.ClassifyAs(ProtocolTLS, UseCertificateAuthorityIntermediate, "intermediate", []string{"P-256"})
	for _, line := range p.UnusedRules() {
		if line == "primitive P-256, used for certificate-authority" {
			t.Errorf("the use rule applied but is listed: %v", p.UnusedRules())
		}
	}
}
