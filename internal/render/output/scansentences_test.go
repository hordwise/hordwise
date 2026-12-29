package output

import (
	"slices"
	"testing"
)

func TestScanSentences(t *testing.T) {
	for given, want := range map[string]string{
		"could not read /etc/x.pem: permission denied": "Could not read /etc/x.pem: permission denied.",
		"the server's answer was cut off":              "The server's answer was cut off.",
		"nginx (/etc/n.conf) names a missing file":     "nginx (/etc/n.conf) names a missing file.",
		"payroll (/etc/p) names a missing file":        "payroll (/etc/p) names a missing file.",
		"nginx is not running":                         "nginx is not running.",
		"tls-crypt is needed":                          "tls-crypt is needed.",
		"/srv/a.pem could not be read":                 "/srv/a.pem could not be read.",
		"A sentence (with a note.)":                    "A sentence (with a note.)",
		`refused: "".`:                                 `Refused: "".`,
		`refused: ""`:                                  `Refused: "".`,
		"":                                             "",
	} {
		if got := scanSentences([]string{given}); !slices.Equal(got, []string{want}) {
			t.Errorf("%q: got %q, want %q", given, got, want)
		}
	}
}
