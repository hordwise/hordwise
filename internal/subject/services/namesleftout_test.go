package services

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/servicereport"
)

// TestNamesLeftOut: the kinds of name share a sentence, and other reasons have their own.
func TestNamesLeftOut(t *testing.T) {
	for _, test := range []struct {
		reasons []string
		want    string
	}{
		{[]string{servicereport.NamesThatAre + "not host names"}, "On port 443, Hordwise left out any names in the settings that are not host names."},
		{[]string{servicereport.NamesThatAre + "wildcards", "there was no result for a.test (no TLS)", servicereport.NamesThatAre + "IP addresses"},
			"On port 443, Hordwise left out any names in the settings that are wildcards or IP addresses. On port 443, there was no result for a.test (no TLS)."},
	} {
		if got := namesLeftOut(443, test.reasons); got != test.want {
			t.Errorf("got %q, want %q", got, test.want)
		}
	}
}

// TestUnknownProtocol: the machine scan has no option to name a protocol, and does not
// advise one.
func TestUnknownProtocol(t *testing.T) {
	const want = "Hordwise did not recognise the protocol on port 33060 (mysqld)."
	if got := noResult(servicereport.UnknownProtocol, []string{"33060 (mysqld)"}); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
