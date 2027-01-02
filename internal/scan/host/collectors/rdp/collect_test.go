package rdp

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// fakeRegistry is a registry made of a map, by "key|name".
type fakeRegistry map[string]int

func (r fakeRegistry) Integer(key, name string) (uint64, bool) {
	value, found := r[key+"|"+name]
	return uint64(value), found
}
func (fakeRegistry) Strings(string, string) ([]string, bool) { return nil, false }
func (fakeRegistry) SubKeys(string) []string                 { return nil }

// allowed describes what was read: "TLS", and the ciphers of Remote Desktop's own encryption.
func allowed(registry fakeRegistry) string {
	found := read(registry)
	if found == nil {
		return "off"
	}
	words := []string{}
	if found.TLS {
		words = append(words, "TLS")
	}
	for _, cipher := range found.Ciphers {
		words = append(words, strings.TrimSuffix(strings.TrimPrefix(cipher.Name, "RC4 with "), "-bit keys"))
	}
	return strings.Join(words, " ")
}

// TestMeasured: what Windows Server 2022 and the 2028 preview accepted with each combination.
func TestMeasured(t *testing.T) {
	t.Parallel()
	const all, high, fips = "Triple DES 128 56 40", "Triple DES 128", "Triple DES"
	for layer, levels := range [][]string{
		{all, all, high, fips},
		{all, "TLS " + all, "TLS " + high, "TLS " + fips},
		{"TLS", "TLS", "TLS", "TLS"},
	} {
		for i, want := range levels {
			registry := fakeRegistry{serverKey + "|fDenyTSConnections": 0, stationKey + "|SecurityLayer": layer, stationKey + "|MinEncryptionLevel": i + 1, stationKey + "|UserAuthentication": 0}
			if got := allowed(registry); got != want {
				t.Errorf("layer %d, level %d: %q, want %q", layer, i+1, got, want)
			}
			registry[stationKey+"|UserAuthentication"] = 1
			if got := allowed(registry); got != "TLS" {
				t.Errorf("layer %d, level %d, login first: %q", layer, i+1, got)
			}
		}
	}
}

func TestWhichSettingCounts(t *testing.T) {
	t.Parallel()
	const on, all = serverKey + "|fDenyTSConnections", "Triple DES 128 56 40"
	for name, c := range map[string]struct {
		registry fakeRegistry
		want     string
	}{
		"nothing set":             {fakeRegistry{}, "off"},
		"switched off":            {fakeRegistry{on: 1}, "off"},
		"off by policy":           {fakeRegistry{on: 0, policyKey + "|fDenyTSConnections": 1}, "off"},
		"on by policy":            {fakeRegistry{on: 1, policyKey + "|fDenyTSConnections": 0}, "TLS"},
		"on, nothing else set":    {fakeRegistry{on: 0}, "TLS"},
		"a choice, with no level": {fakeRegistry{on: 0, stationKey + "|SecurityLayer": 1}, all},
		"layer by policy":         {fakeRegistry{on: 0, stationKey + "|SecurityLayer": 2, policyKey + "|SecurityLayer": 0}, all},
		"level by policy":         {fakeRegistry{on: 0, stationKey + "|SecurityLayer": 0, stationKey + "|MinEncryptionLevel": 2, policyKey + "|MinEncryptionLevel": 3}, "Triple DES 128"},
		"login by policy":         {fakeRegistry{on: 0, stationKey + "|SecurityLayer": 0, policyKey + "|UserAuthentication": 1}, "TLS"},
		"FIPS mode":               {fakeRegistry{on: 0, stationKey + "|SecurityLayer": 0, sysconfig.WindowsFIPSKey + "|Enabled": 1}, "Triple DES"},
	} {
		if got := allowed(c.registry); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if found := read(fakeRegistry{on: 0, stationKey + "|PortNumber": 3390, stationKey + "|UserAuthentication": 1}); found.Port != 3390 || !found.LoginFirst {
		t.Errorf("got %+v", found)
	}
}
