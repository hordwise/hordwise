package kerberos

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/kerberosreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
)

// fakeRegistry is a registry made of a map of numbers, by "key|name".
type fakeRegistry map[string]uint64

func (r fakeRegistry) Integer(key, name string) (uint64, bool) {
	v, ok := r[key+"|"+name]
	return v, ok
}
func (fakeRegistry) Strings(string, string) ([]string, bool) { return nil, false }
func (fakeRegistry) SubKeys(string) []string                 { return nil }

const (
	policy  = policyKey + "|" + kerberosreport.WindowsAllowed
	system  = systemKey + "|" + kerberosreport.WindowsAllowed
	assumed = kdcKey + "|" + kerberosreport.WindowsAssumed
	kdc     = kdcKey + "|Start"

	aes = "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96"
	rc4 = " arcfour-hmac"
	des = " des-cbc-md5 des-cbc-crc"
)

// described is what was collected, a line for each setting.
func described(registry fakeRegistry, build int, inDomain bool) string {
	report := &machinereport.Report{}
	collectWindows(report, registry, build, inDomain)
	lines := []string{}
	for _, s := range report.Kerberos {
		names := []string{}
		for _, t := range s.Types {
			names = append(names, t.Name)
			if len(t.Primitives) == 0 {
				names = append(names, "(no primitives)")
			}
		}
		line := strings.Join(names, " ")
		if s.Default {
			line = "default: " + line
		}
		if s.Default != (s.File == "") {
			line += " WRONG PLACE " + s.File
		}
		if s.Name == kerberosreport.WindowsAssumed {
			line = "assumed " + line
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "; ")
}

// Each value without a domain controller was tried on Windows Server 2022 or the Server 2028
// preview, 2027-01-02, and the types are those that it then asked for.
func TestWindows(t *testing.T) {
	t.Parallel()
	const s2022, s2025, s2028 = 20348, 26100, 29706
	for _, c := range []struct {
		name     string
		registry fakeRegistry
		build    int
		want     string
	}{
		{"2016", nil, 14393, "default: " + aes + rc4},
		{"2022", nil, s2022, "default: " + aes + rc4},
		{"Windows 11", nil, 26300, "default: " + aes + rc4},
		{"2028", nil, s2028, "default: " + aes},
		{"too old to know", nil, 10240, "default: "},
		{"between the two", nil, 28000, "default: "},
		{"AES only", fakeRegistry{policy: 0x18}, s2022, aes},
		{"RC4 back", fakeRegistry{policy: 0x1c}, s2028, aes + rc4},
		{"policy wins", fakeRegistry{policy: 0x18, system: 0x10}, s2022, aes},
		{"the other key", fakeRegistry{system: 0x10}, s2022, "aes256-cts-hmac-sha1-96"},
		{"RC4 only", fakeRegistry{system: 0x24}, s2022, "arcfour-hmac"},
		{"all", fakeRegistry{system: 0x1f}, s2022, aes + rc4 + des},
		{"all, without DES", fakeRegistry{system: 0x1f}, s2028, aes + rc4},
		{"nothing", fakeRegistry{system: 0}, s2022, "default: " + aes + rc4},
		{"only SHA-2", fakeRegistry{system: 0xc0}, s2022, "default: " + aes + rc4},
		{"only session keys", fakeRegistry{system: 0x20}, s2022, "default: " + aes + rc4},
		{"future types", fakeRegistry{system: 0x7ffffff8}, s2022, aes},
		{"a domain controller", fakeRegistry{kdc: 2}, s2025, "default: " + aes + rc4 + "; assumed default: "},
		{"with a setting", fakeRegistry{kdc: 2, policy: 0x18, assumed: 0x24}, s2025, aes + "; assumed aes256-cts-hmac-sha1-96-sk arcfour-hmac"},
		{"one switched off", fakeRegistry{kdc: serviceDisabled, policy: 0x18, assumed: 0x24}, s2025, aes},
	} {
		if got := described(c.registry, c.build, true); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
	// Outside a domain, only what someone set counts.
	if got := described(nil, s2022, false); got != "" {
		t.Errorf("no domain: %s", got)
	}
	if got := described(fakeRegistry{policy: 0x18}, s2022, false); got != aes {
		t.Errorf("no domain, with a setting: %s", got)
	}
}
