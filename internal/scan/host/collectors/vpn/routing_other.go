//go:build !windows

package vpn

// routingRuns is only asked on Windows.
func routingRuns() bool { return false }
