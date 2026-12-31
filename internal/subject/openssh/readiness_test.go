package openssh

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
)

func TestKexAnswer(t *testing.T) {
	for _, test := range []struct{ setting, version, want string }{
		{"", "10.0", machinereport.ReadyYes},
		{"", "8.9", machinereport.ReadyNo},
		{"", "", machinereport.ReadyUnknown},
		{"curve25519-sha256,ecdh-sha2-nistp256", "10.0", machinereport.ReadyNo},
		{"mlkem768x25519-sha256,curve25519-sha256", "", machinereport.ReadyYes},
		{"sntrup761*,curve25519-sha256", "", machinereport.ReadyYes},
		{"+diffie-hellman-group14-sha1", "10.0", machinereport.ReadyYes},
		{"+diffie-hellman-group14-sha1", "8.0", machinereport.ReadyNo},
		{"+sntrup761x25519-sha512@openssh.com", "8.5", machinereport.ReadyYes},
		{"-sntrup761*", "9.6", machinereport.ReadyNo},
		{"-sntrup761*", "9.9", machinereport.ReadyYes}, // mlkem768 is left
		{"-sntrup761*,mlkem*", "10.0", machinereport.ReadyNo},
		{"^curve25519-sha256", "10.0", machinereport.ReadyYes},
	} {
		if got, why, _ := kexAnswer(test.setting, test.version); got != test.want {
			t.Errorf("%q with %q: %s (%s), want %s", test.setting, test.version, got, why, test.want)
		}
	}
}

func TestWindowsKexAnswer(t *testing.T) {
	for _, test := range []struct{ setting, version, want string }{
		{"", "9.5", machinereport.ReadyNo},
		{"mlkem768x25519-sha256", "9.5", machinereport.ReadyNo},
		{"", "9.8", machinereport.ReadyNo},
		{"", "10.0", machinereport.ReadyYes},
		{"curve25519-sha256", "10.0", machinereport.ReadyNo},
		{"", "", machinereport.ReadyUnknown},
	} {
		if got, why, _ := windowsKexAnswer(test.setting, test.version); got != test.want {
			t.Errorf("%q with %q: %s (%s)", test.setting, test.version, got, why)
		}
	}
}

func TestUpstreamOf(t *testing.T) {
	for version, want := range map[string]string{"1:10.0p1-7": "10.0", "9.9p1-7.el10": "9.9", "9.6.p1": "9.6", "": ""} {
		if got := upstreamOf(version); got != want {
			t.Errorf("%q: %q", version, got)
		}
	}
}
