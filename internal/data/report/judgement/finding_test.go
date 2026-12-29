package judgement

import (
	"encoding/json"
	"slices"
	"testing"
)

// JSON has each finding as one sentence, which is read back as it was written.
func TestFindingAsOneLine(t *testing.T) {
	list := Findings{
		{Text: "a"},
		{Text: "b", Classification: Compliant},
		{Text: "c", Classification: NotPreferred, Reasons: []string{"x; y", "z"}},
		{Text: "d", Reasons: []string{"x"}},
	}
	want := []string{"a", "b (compliant)", "c (compliant-not-preferred; x; y; z)", "d (x)"}
	if got := list.Lines(); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	written, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	if err := json.Unmarshal(written, &texts); err != nil || !slices.Equal(texts, want) {
		t.Errorf("JSON holds %s (%v)", written, err)
	}
	var again Findings
	if err := json.Unmarshal(written, &again); err != nil || !slices.Equal(again.Lines(), want) {
		t.Errorf("read back as %q (%v)", again.Lines(), err)
	}
}

// What a quantum computer does is said once, and a primitive's name is written
// as people write it.
func TestToldOnce(t *testing.T) {
	transport := Reason{Primitives: []string{"RSA-key-transport"}, Text: RecordedTrafficReason}
	quantum := Reason{Primitives: []string{"RSA"}, Text: "quantum-vulnerable"}
	old := Reason{Primitives: []string{"RSA-key-transport"}, Text: "no forward secrecy"}
	for want, reasons := range map[string][]Reason{
		"RSA key transport: " + RecordedTrafficReason:                    {transport, quantum},
		"RSA key transport: no forward secrecy; RSA: quantum-vulnerable": {old, quantum},
		"RSA: quantum-vulnerable":                                        {quantum},
	} {
		if got := (Verdict{Reasons: reasons}).Reason(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
