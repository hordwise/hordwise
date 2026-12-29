package ike

import (
	"strings"
	"testing"
)

// TestService checks that port 4500 is named as NAT traversal, and that the
// protocol is taken to be IKE on both its ports.
func TestService(t *testing.T) {
	if got := (Scanning{}).Service("4500"); !strings.Contains(got, "NAT traversal") {
		t.Errorf("service on 4500 = %q", got)
	}
	if got := (Scanning{}).Service("500"); strings.Contains(got, "NAT") {
		t.Errorf("service on 500 = %q", got)
	}
	if ports := (Scanning{}).UDPPorts(); len(ports) != 2 {
		t.Errorf("UDP ports = %v", ports)
	}
}
