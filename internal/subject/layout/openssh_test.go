package layout

import (
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/subject"
)

// lists draws a long list as its label and its items.
type lists struct{ subject.Drawing }

func (lists) LongList(label string, items []string) string {
	return label + ": " + strings.Join(items, " ")
}

// A list of algorithms is drawn as one, with what the report says after it. Anything
// else stays as it is.
func TestSettingValue(t *testing.T) {
	for _, c := range []struct{ name, value, want string }{
		{"Ciphers", "a,b", "2 algorithms: a b"},
		{"Ciphers", "+a,b", "2 algorithms: +a b"},
		{"Ciphers", "a,b (a `Match` block sets it)", "2 algorithms: a b (a `Match` block sets it)"},
		{"Ciphers", "a", "a"},
		{"RequiredRSASize", "2048", "2048"},
		{"Ciphers", NotSet("ssh"), "not set, which means that ssh uses its own default"},
		{"AuthenticationMethods", "publickey,password", "publickey,password"},
	} {
		if got := settingValue(lists{}, c.name, c.value); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.name, c.value, got, c.want)
		}
	}
}
