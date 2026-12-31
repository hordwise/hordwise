package macostls

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
)

func TestStacks(t *testing.T) {
	const yes, no, unknown = machinereport.ReadyYes, machinereport.ReadyNo, machinereport.ReadyUnknown
	for _, c := range []struct{ version, apps, libreSSL string }{
		{"26.7.3", yes, no},
		{"26.0", yes, no},
		{"15.7.2", no, no},
		{"10.15.7", no, no},
		{"27.0", yes, unknown}, // its LibreSSL has not been looked at
		{"", unknown, unknown},
		{"soon", unknown, unknown},
	} {
		report := &machinereport.Report{Machine: machinereport.Machine{OS: "darwin", OSVersion: c.version}}
		parts := Subject{}.Stacks(report)
		if len(parts) != 2 {
			t.Fatalf("macOS %q: %d parts, want 2", c.version, len(parts))
		}
		for i, want := range []string{c.apps, c.libreSSL} {
			if parts[i].PostQuantum != want || parts[i].Why == "" || parts[i].Protocol != machinereport.AnswerTLS {
				t.Errorf("macOS %q, %s: %s (%s), want %s", c.version, parts[i].What, parts[i].PostQuantum, parts[i].Why, want)
			}
		}
	}
	for _, os := range []string{"linux", "windows", "freebsd"} {
		report := &machinereport.Report{Machine: machinereport.Machine{OS: os, OSVersion: "26.0"}}
		if got := (Subject{}).Stacks(report); (Subject{}).Present(report) || len(got) != 0 {
			t.Errorf("%s has macOS's TLS: %v", os, got)
		}
	}
}
