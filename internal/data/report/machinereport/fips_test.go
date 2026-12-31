package machinereport

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/scalar"
)

// TestFIPSText: FreeBSD and macOS have no FIPS mode, which is not the same as not knowing.
func TestFIPSText(t *testing.T) {
	for _, test := range []struct {
		os   string
		mode scalar.Tri
		want string
	}{{"freebsd", scalar.Unknown, "none"}, {"darwin", scalar.Unknown, "none"}, {"linux", scalar.Unknown, "unknown"}, {"linux", scalar.Yes, "on"}, {"windows", scalar.No, "off"}} {
		if got := (&Report{Machine: Machine{OS: test.os}, FIPSMode: test.mode}).FIPSText(); got != test.want {
			t.Errorf("%+v: got %q", test, got)
		}
	}
}
