package layout

import (
	"reflect"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/subject"
)

// TestWithoutEmptyColumns: a column stays if any row has something in it.
func TestWithoutEmptyColumns(t *testing.T) {
	got := WithoutEmptyColumns([][]string{{"A", "B", "C"}, {"1", "", ""}, {"", "", "3"}})
	if want := [][]string{{"A", "C"}, {"1", ""}, {"", "3"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// drawn draws only the cells that the test looks at.
type drawn struct{ subject.Drawing }

func (drawn) ExtraReasons(v judgement.Verdict) []string {
	texts := []string{}
	for _, reason := range v.Reasons {
		texts = append(texts, reason.Text)
	}
	return texts
}
func (drawn) ClassCell(class string, reasons []string) string {
	return class + " (" + strings.Join(reasons, "; ") + ")"
}
func (drawn) CellList(items ...string) string { return strings.Join(items, " | ") }

// TestKeyAndSignatureCell: a reason about the signature names the algorithm, and one that
// the key's verdict gives already is not repeated.
func TestKeyAndSignatureCell(t *testing.T) {
	verdict := func(class string, reasons ...judgement.Reason) judgement.Verdict {
		return judgement.Verdict{Classification: class, Reasons: reasons}
	}
	shared := judgement.Reason{Primitives: []string{"RSA"}, Text: "shared"}
	old := judgement.Reason{Primitives: []string{"SHA-1"}, Text: "no longer safe for signatures"}
	key := verdict("compliant", shared)
	for want, signature := range map[string]judgement.Verdict{
		"compliant (shared)": {},
		"compliant (shared; SHA-1: no longer safe for signatures)":                                verdict("compliant", shared, old),
		"key compliant (shared) | signature non-compliant (SHA-1: no longer safe for signatures)": verdict("non-compliant", old),
	} {
		if got := KeyAndSignatureCell(key, signature, drawn{}); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
