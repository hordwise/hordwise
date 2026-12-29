package collecting

import (
	"slices"
	"strings"
	"testing"
)

// needy is a collector that needs others, and does nothing else.
type needy []string

func (n needy) Needs() []string { return n }

func TestCollectingOrder(t *testing.T) {
	part := func(name string, needs ...string) Reader { return Reader{name, needy(needs)} }
	for _, test := range []struct {
		name          string
		finderNeeds   []string
		parts         []Reader
		before, after string
		fault         string // part of the one fault, or "" for none
	}{
		{name: "nobody needs anything: the list's order",
			parts: []Reader{part("a"), part("b"), part("c")}, after: "a b c"},
		{name: "what is needed comes first, the rest stay in order",
			parts: []Reader{part("a", "c"), part("b"), part("c", "d"), part("d")}, after: "d c a b"},
		{name: "a finder's need, with its own, comes before the search",
			finderNeeds: []string{"c"},
			parts:       []Reader{part("a"), part("b"), part("c", "a")}, before: "a c", after: "b"},
		{name: "a name nobody has",
			parts: []Reader{part("a", "lost"), part("b")}, after: "a b", fault: "a needs lost"},
		{name: "a finder's need that nobody has",
			finderNeeds: []string{"lost"},
			parts:       []Reader{part("a")}, after: "a", fault: "finder needs lost"},
		{name: "two that need each other are still both collected",
			parts: []Reader{part("a", "b"), part("b", "a")}, after: "b a", fault: "need each other: a, b, a"},
		{name: "one that needs itself",
			parts: []Reader{part("a", "a")}, after: "a", fault: "need each other: a, a"},
	} {
		t.Run(test.name, func(t *testing.T) {
			set := Set{Finders: []Reader{{"finder", needy(test.finderNeeds)}}, Parts: test.parts}
			before, after, faults := set.CollectingOrder()
			names := func(readers []Reader) string {
				found := []string{}
				for _, r := range readers {
					found = append(found, r.Name)
				}
				return strings.Join(found, " ")
			}
			if names(before) != test.before || names(after) != test.after {
				t.Errorf("before the search %q, after it %q; want %q and %q", names(before), names(after), test.before, test.after)
			}
			switch {
			case test.fault == "" && len(faults) > 0:
				t.Errorf("faults: %q", faults)
			case test.fault != "" && (len(faults) != 1 || !strings.Contains(faults[0], test.fault)):
				t.Errorf("faults %q, want one with %q", faults, test.fault)
			}
		})
	}
}

func TestWorkspace(t *testing.T) {
	work := NewWorkspace()
	work.Note("lists", "/b")
	work.Note("lists", "/a")
	if got := work.Notes("lists"); !slices.Equal(got, []string{"/b", "/a"}) {
		t.Errorf("notes: %q", got)
	}
	if got := work.Notes("others"); len(got) != 0 {
		t.Errorf("notes of a topic with none: %q", got)
	}

	// Two slots with one name but different types do not meet.
	number, words := NewSlot[int]("same"), NewSlot[[]string]("same")
	if _, kept := number.Kept(work); kept {
		t.Error("something was kept before Keep")
	}
	number.Keep(work, 1)
	number.Keep(work, 2)
	if got, kept := number.Kept(work); !kept || got != 2 {
		t.Errorf("kept %d (%v), want 2", got, kept)
	}
	if got, kept := words.Kept(work); kept || got != nil {
		t.Errorf("the other slot gave %q", got)
	}
}
