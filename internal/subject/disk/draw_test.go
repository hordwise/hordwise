package disk

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/diskreport"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/scalar"
	"github.com/dernspur/dernspur/internal/subject"
)

// TestKeyText: only a size that is that of XTS's two keys is explained.
func TestKeyText(t *testing.T) {
	for _, c := range []struct {
		algorithm string
		bits      int
		want      string
	}{
		{"AES-256-XTS", 512, "512 bits, as XTS uses two keys of 256 bits"},
		{"AES-256-XTS", 256, "256 bits"}, // GELI gives the size of one
		{"AES-256-CBC", 256, "256 bits"},
	} {
		if got := keyText(c.algorithm, c.bits); got != c.want {
			t.Errorf("%s, %d: got %q", c.algorithm, c.bits, got)
		}
	}
}

// drawn draws only the cells that the test looks at.
type drawn struct{ subject.Drawing }

func (drawn) NotAssessed(reason string) string       { return "not assessed: " + reason }
func (drawn) VerdictCell(v judgement.Verdict) string { return v.Classification }

// TestUnlockCells: a method that is not judged says why.
func TestUnlockCells(t *testing.T) {
	for _, c := range []struct {
		publicKey     scalar.Tri
		class         string
		uses, verdict string
	}{
		{scalar.Yes, "non-compliant", "yes", "non-compliant"},
		{scalar.Yes, "", "yes", "not assessed: its algorithm is not known"},
		{scalar.No, "", "no", "not assessed: it uses no public-key cryptography"},
		{scalar.Unknown, "", "not known", "not assessed: it may use public-key cryptography"},
	} {
		uses, verdict := unlockCells(diskreport.UnlockMethod{PublicKey: c.publicKey}, judgement.Verdict{Classification: c.class}, drawn{})
		if uses != c.uses || verdict != c.verdict {
			t.Errorf("%+v: got %q and %q", c, uses, verdict)
		}
	}
}
