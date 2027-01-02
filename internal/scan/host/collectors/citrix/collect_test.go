package citrix

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// fakeRegistry is a registry made of a map, by the name of the value. Every one is the agent's but FIPS.
type fakeRegistry map[string]int

func (r fakeRegistry) Integer(key, name string) (uint64, bool) {
	if key == sysconfig.WindowsFIPSKey {
		name = "FIPS"
	} else if key != agentKey {
		return 0, false
	}
	value, found := r[name]
	return uint64(value), found
}
func (fakeRegistry) Strings(string, string) ([]string, bool) { return nil, false }
func (fakeRegistry) SubKeys(key string) []string {
	if key == parentKey {
		return []string{"rdpwd", "ICAWD"} // Windows does not mind the case
	}
	return nil
}

// noAgent is the registry of a machine without Citrix.
type noAgent struct{ fakeRegistry }

func (noAgent) SubKeys(string) []string { return []string{"rdpwd"} }

func names(list []settingreport.Algorithm) string {
	words := []string{}
	for _, item := range list {
		words = append(words, strings.TrimPrefix(item.Name, "TLS_"))
	}
	return strings.Join(words, " ")
}

const (
	gcm13A = "AES_256_GCM_SHA384"
	gcm13B = "AES_128_GCM_SHA256"
	gcm12  = "ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	cbc2   = "ECDHE_RSA_WITH_AES_256_CBC_SHA384"
	cbc1   = "ECDHE_RSA_WITH_AES_128_CBC_SHA"
)

// TestRead: the sets are as in Citrix's table, and a version counts only with a cipher suite that it has.
func TestRead(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name             string
		registry         fakeRegistry
		versions, suites []string
	}{
		{"as it comes", fakeRegistry{"SSLEnabled": 1}, []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}, []string{gcm13A, gcm13B, gcm12, cbc2, cbc1}},
		{"SSL 3.0", fakeRegistry{"SSLEnabled": 1, "SSLMinVersion": 1, "SSLCipherSuite": 3}, []string{"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}, []string{gcm13A, gcm13B, gcm12, cbc2, cbc1}},
		{"TLS 1.3 alone", fakeRegistry{"SSLEnabled": 1, "SSLMinVersion": 5}, []string{"TLS 1.3"}, []string{gcm13A, gcm13B}},
		{"GOV", fakeRegistry{"SSLEnabled": 1, "SSLCipherSuite": 1}, []string{"TLS 1.2", "TLS 1.3"}, []string{gcm13A, gcm12, cbc2}},
		{"GOV and FIPS", fakeRegistry{"SSLEnabled": 1, "SSLCipherSuite": 1, "FIPS": 1}, []string{"TLS 1.2", "TLS 1.3"}, []string{gcm13A, gcm13B, gcm12, cbc2}},
		{"COM", fakeRegistry{"SSLEnabled": 1, "SSLCipherSuite": 2}, []string{"TLS 1.0", "TLS 1.1", "TLS 1.2"}, []string{cbc1}},
		{"COM with TLS 1.3 alone", fakeRegistry{"SSLEnabled": 1, "SSLCipherSuite": 2, "SSLMinVersion": 5}, nil, nil},
		{"unknown numbers", fakeRegistry{"SSLEnabled": 1, "SSLCipherSuite": 9, "SSLMinVersion": 9}, []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}, []string{gcm13A, gcm13B, gcm12, cbc2, cbc1}},
		{"off", fakeRegistry{"SSLEnabled": 0, "SSLPort": 444}, nil, nil},
		{"never set", fakeRegistry{}, nil, nil},
	} {
		found := read(c.registry, nil)
		if found == nil {
			t.Fatalf("%s: not found", c.name)
		}
		if names(found.Versions) != strings.Join(c.versions, " ") || names(found.CipherSuites) != strings.Join(c.suites, " ") {
			t.Errorf("%s: %q with %q", c.name, names(found.Versions), names(found.CipherSuites))
		}
		if on := c.registry["SSLEnabled"] == 1; found.TLS != on || (found.Port != 0) != on || found.Versions == nil || found.CipherSuites == nil {
			t.Errorf("%s: %+v", c.name, found)
		}
	}
	if read(noAgent{}, nil) != nil {
		t.Error("a machine without the agent has settings")
	}
	if found := read(fakeRegistry{"SSLEnabled": 1, "SSLPort": 8443}, nil); found.Port != 8443 || found.OldestVersion != "TLS 1.0" || found.SuiteSet != "ALL" {
		t.Errorf("%+v", found)
	}
}

// TestWindowsDecidesToo: what Windows' own settings turn off cannot be used.
func TestWindowsDecidesToo(t *testing.T) {
	t.Parallel()
	windows := &windowsreport.SChannel{}
	for version, status := range map[string]string{"TLS 1.0": windowsreport.StatusDisabled, "TLS 1.1": windowsreport.StatusOnRequest, "TLS 1.2": windowsreport.StatusEnabled, "TLS 1.3": windowsreport.StatusNotSupported} {
		windows.Protocols = append(windows.Protocols, windowsreport.SChannelEntry{Name: version, Side: "client", Status: windowsreport.StatusEnabled},
			windowsreport.SChannelEntry{Name: version, Side: "server", Status: status})
	}
	for suite, status := range map[string]string{gcm13A: windowsreport.StatusEnabled, gcm12: windowsreport.StatusEnabled, cbc2: windowsreport.StatusDisabled, cbc1: windowsreport.StatusOnRequest} {
		windows.CipherSuites = append(windows.CipherSuites, windowsreport.SChannelEntry{Name: "TLS_" + suite, Status: status})
	}
	found := read(fakeRegistry{"SSLEnabled": 1}, windows)
	if got := names(found.Versions); got != "TLS 1.1 TLS 1.2" {
		t.Errorf("versions: %q", got)
	}
	if got := names(found.CipherSuites); got != gcm12+" "+cbc1 {
		t.Errorf("cipher suites: %q", got)
	}
}

// TestSuitesAreKnown: each number is the cipher suite that the comment beside it says.
func TestSuitesAreKnown(t *testing.T) {
	t.Parallel()
	got := []string{}
	for _, suite := range suites {
		got = append(got, strings.TrimPrefix(describe(suite.id).Name, "TLS_"))
		if len(tlsreport.CipherSuitePrimitives(describe(suite.id))) == 0 {
			t.Error("no primitives for " + strconv.Itoa(int(suite.id)))
		}
	}
	if !slices.Equal(got, []string{gcm13A, gcm13B, gcm12, cbc2, cbc1}) {
		t.Errorf("got %q", got)
	}
}
