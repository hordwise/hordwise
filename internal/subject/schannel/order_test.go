package schannel

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
)

// TestAskedForLast: the note says that the suites used only on request come
// last only where that is true of the list.
func TestAskedForLast(t *testing.T) {
	const on, asked = windowsreport.StatusEnabled, windowsreport.StatusOnRequest
	for name, c := range map[string]struct {
		statuses []string
		want     bool
	}{
		"last":             {[]string{on, on, asked, asked}, true},
		"none":             {[]string{on, on}, false},
		"among the others": {[]string{on, asked, on, asked}, false},
		"no suites":        {nil, false},
	} {
		suites := []windowsreport.SChannelEntry{}
		for _, status := range c.statuses {
			suites = append(suites, windowsreport.SChannelEntry{Status: status})
		}
		if got := askedForLast(suites); (got != "") != c.want {
			t.Errorf("%s: got %q", name, got)
		}
	}
}
