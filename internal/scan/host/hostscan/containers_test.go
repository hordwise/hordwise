package hostscan

import (
	"slices"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/diskreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensshreport"
	"github.com/hordwise/hordwise/internal/data/report/vpnreport"
)

// TestFindPathsAsksTheCollectors checks that the files of the collectors
// (collecting.Pathed) are among those looked up in the container folders, so
// that a setting inside a container is reported as the container's.
func TestFindPathsAsksTheCollectors(t *testing.T) {
	report := &machinereport.Report{
		SSHServers:     []opensshreport.Server{{Path: "/etc/ssh/sshd_config"}},
		SSHClients:     []opensshreport.Client{{Path: "/etc/ssh/ssh_config"}},
		DiskEncryption: &diskreport.Encryption{Volumes: []diskreport.Volume{{Device: "/dev/sda3"}}},
		VPN: &vpnreport.Settings{
			IPsec:     []vpnreport.IPsecConnection{{File: "/etc/swanctl/swanctl.conf"}},
			WireGuard: []vpnreport.WireGuardTunnel{{File: "/etc/wireguard/wg0.conf"}},
		},
		Certificates: []certreport.MachineCertificate{{Store: "/etc/nginx/server.pem"}},
	}
	paths := findPaths(report)
	for _, want := range []string{"/etc/ssh/sshd_config", "/etc/ssh/ssh_config", "/dev/sda3",
		"/etc/swanctl/swanctl.conf", "/etc/wireguard/wg0.conf", "/etc/nginx/server.pem"} {
		if !slices.Contains(paths, want) {
			t.Errorf("%s is not looked up: %q", want, paths)
		}
	}
}
