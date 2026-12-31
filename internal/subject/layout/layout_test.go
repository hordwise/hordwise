package layout

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
)

// A row's reason names a primitive only where the row does not name it already.
func TestWithoutOwnName(t *testing.T) {
	because := func(names ...string) judgement.Verdict {
		return judgement.Verdict{Classification: "bad", Reasons: []judgement.Reason{{Primitives: names, Text: "old"}}}
	}
	for _, c := range []struct {
		primitives []string
		verdict    judgement.Verdict
		want       string
	}{
		{[]string{"P-256"}, because("P-256"), "old"},
		{[]string{"SHA-1"}, because("SHA-1"), "old"},
		{[]string{"X25519", "SHA-256"}, because("X25519"), "old"},            // an SSH method and its hash
		{[]string{"FFDH-2048", "SHA-1"}, because("SHA-1"), "SHA-1: old"},     // the hash is the weak part
		{[]string{"X25519", "ML-KEM-768"}, because("X25519"), "X25519: old"}, // half of a hybrid
		{[]string{"AES-256", "CBC"}, because("CBC"), "CBC: old"},
		{nil, because("P-256"), "P-256: old"},
		// A signature scheme with a reason for each half: both are named.
		{[]string{"DSA", "SHA-1"}, judgement.Verdict{Classification: "bad", Reasons: []judgement.Reason{
			{Primitives: []string{"DSA"}, Text: "old"}, {Primitives: []string{"SHA-1"}, Text: "weak"}}}, "DSA: old; SHA-1: weak"},
	} {
		got := WithoutOwnName(c.verdict, c.primitives)
		if got.Reason() != c.want || got.Classification != "bad" {
			t.Errorf("%v: got %q (%s), want %q", c.primitives, got.Reason(), got.Classification, c.want)
		}
		if len(c.verdict.Reasons[0].Primitives) == 0 {
			t.Errorf("%v: the verdict it was given was changed", c.primitives)
		}
	}
}
