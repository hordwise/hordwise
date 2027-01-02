package smb

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
)

// TestSame: the two sides are drawn as one only if everything but the side is the same.
func TestSame(t *testing.T) {
	side := func(server, required bool, cipher string) smbreport.Side {
		return smbreport.Side{Server: server, EncryptionRequired: required, Ciphers: []settingreport.Algorithm{{Name: cipher}}}
	}
	for name, c := range map[string]struct {
		a, b smbreport.Side
		want bool
	}{
		"the same":           {side(true, false, "a"), side(false, false, "a"), true},
		"another cipher":     {side(true, false, "a"), side(false, false, "b"), false},
		"encryption differs": {side(true, true, "a"), side(false, false, "a"), false},
	} {
		if got := same(c.a, c.b); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
		if !c.a.Server {
			t.Errorf("%s: comparing changed a side", name)
		}
	}
}
