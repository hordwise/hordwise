package wording

import (
	"cmp"
	"testing"
)

func TestCount(t *testing.T) {
	cases := []struct {
		n    int
		want string
	}{{0, "0 servers"}, {1, "1 server"}, {2, "2 servers"}}
	for _, c := range cases {
		if got := Count(c.n, "server"); got != c.want {
			t.Errorf("Count(%d) = %q, want %q", c.n, got, c.want)
		}
	}
	if Were(1) != "was" || Were(2) != "were" || Are(1) != "is" || Are(0) != "are" {
		t.Error("Were does not agree with the number")
	}
}

func TestCountAddsEsAfterS(t *testing.T) {
	if got := Count(3, "process"); got != "3 processes" {
		t.Errorf("Count(3, process) = %q, want 3 processes", got)
	}
	if got := Count(1, "process"); got != "1 process" {
		t.Errorf("Count(1, process) = %q, want 1 process", got)
	}
}

func TestList(t *testing.T) {
	for want, names := range map[string][]string{"": nil, "a": {"a"}, "a and b": {"a", "b"}, "a, b and c": {"a", "b", "c"}} {
		if got := List(names); got != want {
			t.Errorf("%q: got %q, want %q", names, got, want)
		}
	}
}

// TestCompareNames: each list is in order, and the reverse is told too.
func TestCompareNames(t *testing.T) {
	for _, names := range [][]string{
		{"172.28.135.60:443", "172.28.135.60:8443", "172.28.135.60:10443", "172.28.135.100:22"},
		{"", "7", "10", "a", "B", "b1", "b2", "B10", "ba"},
		{"n99999999999999999999998", "n99999999999999999999999", "n100000000000000000000000"},
	} {
		for i := range names {
			for j := range names {
				if got, want := CompareNames(names[i], names[j]), cmp.Compare(i, j); got != want {
					t.Errorf("CompareNames(%q, %q) = %d, want %d", names[i], names[j], got, want)
				}
			}
		}
	}
	if CompareNames("Web01", "web1") != 0 {
		t.Error("case, or a zero in front of a number, changes the order")
	}
}

// A backtick in a value would end the code early.
func TestCode(t *testing.T) {
	for value, want := range map[string]string{"a b": "`a b`", "a`b": "`a'b`"} {
		if got := Code(value); got != want {
			t.Errorf("%q: got %q, want %q", value, got, want)
		}
	}
}
