package machinecerts

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/certreport"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
)

func TestKeyText(t *testing.T) {
	for _, test := range []struct{ location, provider, want string }{
		{certreport.KeyInFile, "/etc/pki/tls/private/web.key", "/etc/pki/tls/private/web.key"},
		{certreport.KeyInFile, "/srv/web.pem", "in the same file as the certificate"},
		{certreport.KeyInFile, "", "key file"},
		{"software key store", "Microsoft Software Key Storage Provider", "software key store (Microsoft Software Key Storage Provider)"},
		{"no key file found next to it", "", "no key file found next to it"},
	} {
		c := certreport.MachineCertificate{Store: "/srv/web.pem", KeyLocation: test.location, KeyProvider: test.provider}
		if got := keyText(c); got != test.want {
			t.Errorf("%+v: %q", test, got)
		}
	}
}

func TestStateText(t *testing.T) {
	for want, s := range map[string]certreport.Service{
		"listening on 80, 443": {Use: machinereport.UseListening, Ports: []int{80, 443}},
		"running":              {Use: machinereport.UseRunning},
		"not running":          {Use: machinereport.UseNotSeen},
		"not checked":          {},
	} {
		if got := stateText(s); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
