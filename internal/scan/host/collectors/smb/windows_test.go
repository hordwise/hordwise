package smb

import (
	"fmt"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
)

// fakeRegistry is a registry made of a map, by "key|name".
type fakeRegistry map[string]any

func (r fakeRegistry) Integer(key, name string) (uint64, bool) {
	v, ok := r[key+"|"+name].(int)
	return uint64(v), ok
}
func (r fakeRegistry) Strings(key, name string) ([]string, bool) {
	v, ok := r[key+"|"+name].([]string)
	return v, ok
}
func (fakeRegistry) SubKeys(string) []string { return nil }

// The keys of the two sides, without their start.
const (
	server       = services + `LanmanServer\Parameters|`
	serverPolicy = policies + `LanmanServer|`
	client       = services + `LanmanWorkstation\Parameters|`
	clientPolicy = policies + `LanmanWorkstation|`
)

// machine is a Windows machine as installed, with these settings. nil takes one away.
func machine(settings map[string]any) fakeRegistry {
	r := fakeRegistry{}
	for name, start := range map[string]int{"LanmanServer": 2, "LanmanWorkstation": 2, "srv2": 3, "mrxsmb20": 3} {
		r[services+name+"|Start"] = start
	}
	for name, value := range settings {
		r[name] = value
	}
	return r
}

// described is what was collected for one side, or "" if it was left out.
func described(registry fakeRegistry, build int, server bool) string {
	report := &machinereport.Report{}
	collectWindows(report, registry, build)
	for _, side := range report.SMB {
		if side.Server != server {
			continue
		}
		text := ""
		for _, v := range side.Versions {
			text += strings.TrimPrefix(v.Name, "SMB ") + " (" + strings.Join(v.Primitives, " ") + "), "
		}
		for _, c := range side.Ciphers {
			text += strings.TrimPrefix(c.Name, "AES-") + " "
		}
		if side.EncryptionRequired {
			text += "required"
		}
		return strings.TrimSpace(text)
	}
	return ""
}

// The expected answers are those of real servers and clients, 2027-01-02 (see windows.go), but for
// the cases marked "assumed".
func TestWindows(t *testing.T) {
	t.Parallel()
	const s2016, s2022, s2028 = 14393, 20348, 29706
	const (
		v311    = "3.1.1 (AES-GMAC AES-CMAC HMAC-SHA-256), "
		v30     = "3.0 (AES-CMAC), "
		v2      = "2.0 and 2.1 (HMAC-SHA-256), "
		v1      = "1 (MD5), "
		every   = "128-GCM 128-CCM 256-GCM 256-CCM"
		usual   = v311 + v30 + v2 + every
		older   = "3.1.1 (AES-CMAC), " + v30 + v2 + "128-GCM 128-CCM"
		driver1 = services + "srv|Start"
		client1 = services + "mrxsmb10|Start"
	)
	list := func(names ...string) []string { return names }
	for _, c := range []struct {
		name     string
		settings map[string]any
		build    int
		server   bool
		want     string
	}{
		{"2022", nil, s2022, true, usual},
		{"2028", nil, s2028, true, usual},
		{"a client", nil, s2028, false, usual},
		{"2016 with SMB 1", map[string]any{driver1: 3}, s2016, true, strings.Replace(older, v2, v2+v1, 1)},
		{"2016 without", nil, s2016, true, older},
		{"SMB 1 installed", map[string]any{driver1: 2}, s2022, true, v311 + v30 + v2 + v1 + every},
		{"and switched off", map[string]any{driver1: 2, server + "SMB1": 0}, s2022, true, usual},
		{"its driver disabled (assumed)", map[string]any{driver1: 4}, s2022, true, usual},
		{"SMB 1 in the client", map[string]any{client1: 2}, s2022, false, v311 + v30 + v2 + v1 + every},
		{"SMB 2 off", map[string]any{server + "SMB2": 0}, s2022, true, ""},
		{"only SMB 1", map[string]any{server + "SMB2": 0, driver1: 2}, s2022, true, "1 (MD5),"},
		{"AES-256", map[string]any{server + "CipherSuiteOrder": list("AES_256_GCM", "AES_256_CCM", "")}, s2022, true, v311 + v30 + v2 + "256-GCM 256-CCM"},
		{"policy wins", map[string]any{server + "CipherSuiteOrder": list("AES_256_GCM"), serverPolicy + "CipherSuiteOrder": list("AES_128_CCM")}, s2022, true, v311 + v30 + v2 + "128-CCM"},
		{"no known cipher (assumed)", map[string]any{server + "CipherSuiteOrder": list("x")}, s2022, true, usual},
		{"a list that 2016 does not read (assumed)", map[string]any{server + "CipherSuiteOrder": list("AES_256_GCM")}, s2016, true, older},
		{"3.0 only", map[string]any{server + "MinSmb2Dialect": 768, server + "MaxSmb2Dialect": 770}, s2028, true, v30 + "128-CCM"},
		{"3.0 only, without its cipher", map[string]any{client + "MinSmb2Dialect": 768, client + "MaxSmb2Dialect": 770, client + "CipherSuiteOrder": list("AES_256_GCM")}, s2028, false, strings.TrimSpace(v30)},
		{"3.1.1 only, by policy", map[string]any{server + "MaxSmb2Dialect": 770, serverPolicy + "MinSmb2Dialect": 785, serverPolicy + "MaxSmb2Dialect": 785}, s2028, true, v311 + every},
		{"versions that 2022 does not read", map[string]any{server + "MaxSmb2Dialect": 770}, s2022, true, usual},
		{"encryption required", map[string]any{server + "EncryptData": 1}, s2022, true, usual + " required"},
		{"but clients without it let in (assumed)", map[string]any{server + "EncryptData": 1, server + "RejectUnencryptedAccess": 0}, s2022, true, usual},
		{"required by the client", map[string]any{clientPolicy + "RequireEncryption": 1}, s2028, false, usual + " required"},
		{"file sharing off", map[string]any{services + "LanmanServer|Start": serviceDisabled}, s2022, true, ""},
		{"and the client still on", map[string]any{services + "LanmanServer|Start": serviceDisabled}, s2022, false, usual},
	} {
		if got := described(machine(c.settings), c.build, c.server); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
	report := &machinereport.Report{}
	if collectWindows(report, fakeRegistry{}, s2022); report.SMB != nil {
		t.Error("something was found in an empty registry: " + fmt.Sprint(report.SMB))
	}
}
