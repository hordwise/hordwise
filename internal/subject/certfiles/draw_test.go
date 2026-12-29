package certfiles

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/certreport"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/scalar"
	"github.com/dernspur/dernspur/internal/subject"
)

// drawn draws only the cells that the test looks at.
type drawn struct{ subject.Drawing }

func (drawn) NotAssessed(reason string) string          { return "not assessed: " + reason }
func (drawn) ExtraReasonsCell(judgement.Verdict) string { return "judged" }

// TestKeyFileCells: a key is said to be encrypted only when it is, and one whose kind is not
// known says why it was not judged.
func TestKeyFileCells(t *testing.T) {
	for _, c := range []struct {
		file         certreport.KeyFile
		key, verdict string
	}{
		{certreport.KeyFile{Algorithm: "RSA", Bits: 2048}, "RSA 2048 bits", "judged"},
		{certreport.KeyFile{Encrypted: scalar.Yes}, "not known (encrypted)", "not assessed: the kind of key is not known without its password"},
		{certreport.KeyFile{}, "not known", "not assessed: the kind of key is not known"},
		{certreport.KeyFile{Algorithm: "not known (1.2.3)", Encrypted: scalar.No}, "not known (1.2.3)", "not assessed: the kind of key is not known"},
	} {
		if key, verdict := keyFileCells(c.file, &judgement.Report{}, drawn{}); key != c.key || verdict != c.verdict {
			t.Errorf("%+v: got %q and %q", c.file, key, verdict)
		}
	}
}
