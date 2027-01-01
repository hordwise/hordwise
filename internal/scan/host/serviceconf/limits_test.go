package serviceconf

import (
	"strings"
	"testing"
	"time"
)

// A file of a megabyte that is all one setting must not take minutes to put together. The
// time is far more than is needed, and far less than it took.
func TestLongContinuedSettings(t *testing.T) {
	const count = 300_000
	repeated := func(line string) []string { return strings.Split(strings.Repeat(line+"\n", count), "\n") }
	for name, join := range map[string]func(){
		"continued":   func() { joinContinued(append([]string{"a"}, repeated(" b")...)) },
		"backslashed": func() { joinBackslashed(repeated(`b\`)) },
		"commas":      func() { joinCommas(repeated("b,")) },
		"folded":      func() { joinFolded(append([]string{"a"}, repeated(" b")...)) },
		"properties":  func() { propertyLines(strings.Repeat("b\\\n", count)) },
	} {
		start := time.Now()
		if join(); time.Since(start) > 3*time.Second {
			t.Errorf("%s: %s", name, time.Since(start))
		}
	}
}

func TestJoinFoldedLineEnds(t *testing.T) {
	lines := []string{"a\r", " b\r", " c\r", "d", " e"}
	joinFolded(lines)
	if got := strings.Join(lines, "|"); got != "abc\r|||de|" {
		t.Errorf("got %q", got)
	}
}

// Each of these lines makes the variable twice as long.
func TestLighttpdVariableThatDoubles(t *testing.T) {
	text := "var.a = \"/etc/lighttpd\"\n" + strings.Repeat("var.a = var.a + var.a\n", 24)
	for _, s := range lighttpdSettings(text+"include var.a + \"/x\"\n", map[string]string{}) {
		if len(s.values) == 1 && len(s.values[0]) > maxLighttpdJoined {
			t.Fatalf("%s is %d bytes long", s.word, len(s.values[0]))
		}
	}
}
