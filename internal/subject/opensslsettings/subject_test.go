package opensslsettings

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/opensslrules"
	"github.com/hordwise/hordwise/internal/data/report/cryptopolicyreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensslreport"
)

func TestPresent(t *testing.T) {
	bad := []string{"MaxProtocol = TLSv1.2"}
	for name, test := range map[string]struct {
		report machinereport.Report
		want   bool
	}{
		"nothing":                   {machinereport.Report{}, false},
		"a file that is no trouble": {machinereport.Report{OpenSSLConfigs: []opensslreport.Config{{}}}, false},
		"one that is":               {machinereport.Report{OpenSSLConfigs: []opensslreport.Config{{}, {DefaultSettings: bad}}}, true},
		"one of a program's":        {machinereport.Report{RunningOpenSSLConfigs: []opensslreport.RunningConfig{{}}}, true},
	} {
		if got := (Subject{}).Present(&test.report); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestExtraRows(t *testing.T) {
	const start = "named by `OPENSSL_CONF`"
	for name, test := range map[string]struct {
		config opensslreport.RunningConfig
		policy bool
		want   string // "" for no row
	}{
		"not read":            {opensslreport.RunningConfig{}, true, start + ", and could not be read"},
		"nothing in it":       {opensslreport.RunningConfig{Read: true}, false, start + ", and was not seen to affect post-quantum key establishment"},
		"the usual file":      {opensslreport.RunningConfig{Read: true, NamedBy: opensslrules.IncludeVariable}, false, "read with the files that `OPENSSL_CONF_INCLUDE` leads to, and was not seen to affect post-quantum key establishment"},
		"settings":            {opensslreport.RunningConfig{Read: true, Settings: []string{"a", "b"}}, false, start + ", and was not seen to affect post-quantum key establishment (a; b)"},
		"without the policy":  {opensslreport.RunningConfig{Read: true}, true, start + ", and was not seen to affect post-quantum key establishment. It does not bring in the system's crypto policy"},
		"with the policy":     {opensslreport.RunningConfig{Read: true, UsesCryptoPolicy: true}, true, start + ", and was not seen to affect post-quantum key establishment"},
		"one that is trouble": {opensslreport.RunningConfig{Read: true, DefaultSettings: []string{"MaxProtocol = TLSv1.2"}}, false, ""},
	} {
		report := &machinereport.Report{RunningOpenSSLConfigs: []opensslreport.RunningConfig{test.config}}
		if test.policy {
			report.CryptoPolicy = &cryptopolicyreport.Policy{}
		}
		got := ""
		for _, row := range (Subject{}).extraRows(report) {
			got += row.Reason
		}
		if got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

// The file to change is the one that has the setting, and the reason names the
// configuration that includes it.
func TestIncludedSettingIsPlaced(t *testing.T) {
	included := []opensslreport.IncludedSetting{{Setting: "Groups = X25519", Path: "/etc/ssl/openssl.conf.d/a.cnf"}, {Setting: "MinProtocol = TLSv1.2", Path: "/other.cnf"}}
	bad := []string{"Groups = X25519"}
	report := &machinereport.Report{
		OpenSSLConfigs: []opensslreport.Config{{Path: "/etc/ssl/openssl.cnf", DefaultSettings: bad, IncludedSettings: included}},
		RunningOpenSSLConfigs: []opensslreport.RunningConfig{{Path: "/srv/run.cnf", Programs: []string{"app"}, Read: true, DefaultSettings: bad, IncludedSettings: included},
			{Path: "/etc/ssl/openssl.cnf", Programs: []string{"web"}, Read: true, NamedBy: opensslrules.IncludeVariable, DefaultSettings: bad, IncludedSettings: included}},
	}
	parts := Subject{}.Stacks(report)
	if len(parts) != 3 {
		t.Fatalf("parts: %+v", parts)
	}
	for i, want := range []string{"included by `/etc/ssl/openssl.cnf`: `Groups = X25519` allows no", "included by `/srv/run.cnf`, which `OPENSSL_CONF` names: `Groups = X25519` allows no",
		"included by `/etc/ssl/openssl.cnf`, by way of `OPENSSL_CONF_INCLUDE`: `Groups = X25519` allows no"} {
		if parts[i].Path != "/etc/ssl/openssl.conf.d/a.cnf" || !strings.HasPrefix(parts[i].Why, want) {
			t.Errorf("part %d: %s: %s", i, parts[i].Path, parts[i].Why)
		}
	}
}

// A file that leaves its programs only a FIPS provider is judged by that provider: a row of
// the Settings table if it is no trouble, and a part of the answer if it is.
func TestFIPSOnly(t *testing.T) {
	const start = "named by `OPENSSL_CONF`: it allows only the algorithms of OpenSSL's FIPS provider, "
	for _, test := range []struct {
		provider    *opensslreport.FIPSProvider
		answer, why string // "" for no part
		property    string
	}{
		{nil, "", "", ""},
		{&opensslreport.FIPSProvider{File: "/f", Version: "3.5.4"}, "", "", "; only the FIPS provider 3.5.4"},
		{&opensslreport.FIPSProvider{File: "/f", Version: "3.1.2"}, "no", start + "and 3.1.2 has no ML-KEM (added in 3.5)", "; only the FIPS provider 3.1.2"},
		{&opensslreport.FIPSProvider{File: "/f"}, "unknown", start + "whose version is not known", "; only the FIPS provider"},
		{&opensslreport.FIPSProvider{}, "unknown", start + "whose file was not found", "; only the FIPS provider"},
	} {
		report := &machinereport.Report{RunningOpenSSLConfigs: []opensslreport.RunningConfig{{Path: "/c", Programs: []string{"agent"}, Read: true, FIPSOnly: test.provider}}}
		parts, rows := Subject{}.Stacks(report), Subject{}.extraRows(report)
		if len(parts)+len(rows) != 1 || len(rows) == 1 != (test.answer == "") {
			t.Errorf("%+v: parts %+v, rows %+v", test.provider, parts, rows)
		} else if len(parts) == 1 && (parts[0].PostQuantum != test.answer || parts[0].Why != test.why || parts[0].What != "OpenSSL configuration of agent") {
			t.Errorf("%+v: %+v", test.provider, parts[0])
		}
		if got := (Subject{}).MachineProperties(report)[0].Value; got != "/c: used by agent"+test.property {
			t.Errorf("%+v: %s", test.provider, got)
		}
	}
}
