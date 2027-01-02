package sysconfig

import "testing"

func TestWindowsBuild(t *testing.T) {
	for version, want := range map[string]int{"26100.33650": 26100, "20348": 20348, "": 0, "x": 0} {
		if got := WindowsBuild(version); got != want {
			t.Errorf("%q = %d, want %d", version, got, want)
		}
	}
}
