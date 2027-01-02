// Package vpn reads the machine's own IPsec (strongSwan, Libreswan) and
// WireGuard: which software it has (software.go) and what its settings say
// (vpnconfig/), and puts them in the report (this file). On Windows it reads Windows' own
// VPN server (windowsserver.go). They are judged from the report, by subject/vpn.
package vpn

import (
	"runtime"
	"slices"
	"strconv"

	"github.com/hordwise/hordwise/internal/data/ikeproposal"
	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/vpnreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/vpn/vpnconfig"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// Collector reads the VPN software and its settings. It holds nothing.
type Collector struct{}

var (
	_ collecting.Collecting = Collector{}
	_ collecting.Pathed     = Collector{}
	_ collecting.Watched    = Collector{}
)

// The notes for Windows say what is missing there, where the lack of a VPN section could
// be read as the lack of a VPN.
const (
	windowsNote = "Hordwise does not read VPN settings on Windows, except those of Windows' own VPN server, which is not set up here. Any other VPN connections on this machine are missing from this report. To check a VPN server, scan it over the network."
	serverNote  = "Hordwise reads the settings of Windows' own VPN server, but no other VPN settings on Windows. Any VPN connections that this machine makes to other servers are missing from this report."
)

// Collect finds the IPsec software and reads the settings. It needs the
// packages, so it runs after they are in the report.
func (Collector) Collect(report *machinereport.Report, root string, _ *collecting.Workspace) {
	if runtime.GOOS == "windows" {
		collectWindows(report, sysconfig.SystemRegistry(), routingRuns())
		return
	}
	collectSoftware(report, root)
	collectVPN(report, root)
}

// collectWindows reads the settings of Windows' own VPN server, and says what is not read.
func collectWindows(report *machinereport.Report, registry sysconfig.Registry, running bool) {
	server := readWindowsServer(registry, running)
	if server == nil {
		report.Notes = append(report.Notes, windowsNote)
		return
	}
	report.VPN = &vpnreport.Settings{IPsec: []vpnreport.IPsecConnection{}, WireGuard: []vpnreport.WireGuardTunnel{}, NotRead: []string{}, WindowsServer: server}
	report.Notes = append(report.Notes, serverNote)
}

// collectVPN reads the VPN settings of a Linux or FreeBSD machine. Nothing
// is recorded when there are none.
func collectVPN(report *machinereport.Report, root string) {
	if runtime.GOOS == "windows" {
		return
	}
	vpn := &vpnreport.Settings{IPsec: []vpnreport.IPsecConnection{}, WireGuard: []vpnreport.WireGuardTunnel{}}

	connections := []vpnconfig.IKEConnection{}
	for _, path := range []string{"/etc/swanctl/swanctl.conf", "/etc/strongswan/swanctl/swanctl.conf", "/usr/local/etc/swanctl/swanctl.conf"} {
		if result := vpnconfig.ReadSwanctl(root, path); result != nil {
			connections = append(connections, result.Connections...)
			vpn.NotRead = append(vpn.NotRead, result.NotRead...)
		}
	}
	ipsecFiles := map[string]string{"/etc/strongswan/ipsec.conf": "strongSwan"} // Red Hat's strongSwan
	for _, path := range []string{"/etc/ipsec.conf", "/usr/local/etc/ipsec.conf"} {
		switch {
		case libreswan.program(root) != "":
			ipsecFiles[path] = "Libreswan"
		case strongSwan.program(root) != "":
			ipsecFiles[path] = "strongSwan"
		}
	}
	for _, path := range sortedKeys(ipsecFiles) {
		if result := vpnconfig.ReadIPsecConf(root, path, ipsecFiles[path]); result != nil {
			connections = append(connections, result.Connections...)
			vpn.NotRead = append(vpn.NotRead, result.NotRead...)
		}
	}
	for _, c := range connections {
		vpn.IPsec = append(vpn.IPsec, describeIPsec(c))
	}

	wireGuard := vpnconfig.ReadWireGuard(root)
	vpn.NotRead = append(vpn.NotRead, wireGuard.NotRead...)
	if n := wireGuard.NetworkManagerNotRead; n > 0 {
		report.Problems = append(report.Problems, networkManagerProblem(n))
	}
	for _, t := range wireGuard.Tunnels {
		vpn.WireGuard = append(vpn.WireGuard, describeWireGuard(t))
	}

	if len(vpn.IPsec)+len(vpn.WireGuard)+len(vpn.NotRead) > 0 {
		report.VPN = vpn
	}
}

// networkManagerProblem says that n of NetworkManager's connections could not be read.
func networkManagerProblem(n int) string {
	if n == 1 {
		return "Hordwise could not read 1 NetworkManager connection, as only root may read it. If it is a WireGuard tunnel, it is missing from the VPN section. To include it, run Hordwise as root."
	}
	return "Hordwise could not read " + strconv.Itoa(n) + " NetworkManager connections, as only root may read them. Any WireGuard tunnels among them are missing from the VPN section. To include them, run Hordwise as root."
}

// describeIPsec turns a connection into its report entry (its answer is
// worked out from that, by subject/vpn).
func describeIPsec(c vpnconfig.IKEConnection) vpnreport.IPsecConnection {
	entry := vpnreport.IPsecConnection{Software: c.Software, Name: c.Name, File: c.File, IKEVersion: c.IKEVersion,
		Proposals: c.Proposals, AddsDefault: c.AddsDefault, ESPProposals: c.ESPProposals, KeyEstablishment: []ikereport.AlgorithmReport{}}
	if c.Proposals != "" {
		entry.ProposalsSetIn = c.ProposalsFile
	}
	for _, name := range ikeproposal.AllKeyEstablishmentMethods(c.Parsed) {
		id, _ := ikeproposal.KeyEstablishmentID(name)
		entry.KeyEstablishment = append(entry.KeyEstablishment, ikereport.DescribeKeyEstablishment(id))
	}
	return entry
}

// describeWireGuard turns a tunnel into its report entry (its answer is
// worked out from that, by subject/vpn).
func describeWireGuard(t vpnconfig.WireGuardTunnel) vpnreport.WireGuardTunnel {
	return vpnreport.WireGuardTunnel{Name: t.Name, File: t.File, Source: t.Source, Peers: t.Peers,
		PeersWithPresharedKey: t.WithPresharedKey, PeersKeyElsewhere: t.PresharedKeyUnknown,
		KeyEstablishment: []settingreport.Algorithm{{Name: "X25519", Primitives: []string{"X25519"}}}}
}

// sortedKeys gives a map's keys in order, so the report's order is fixed.
func sortedKeys(m map[string]string) []string {
	keys := []string{}
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// Paths are the files and folders the findings are at (see
// collecting.Pathed).
func (Collector) Paths(report *machinereport.Report) []string {
	paths := []string{}
	if report.VPN != nil {
		for _, c := range report.VPN.IPsec {
			paths = append(paths, c.File)
		}
		for _, t := range report.VPN.WireGuard {
			paths = append(paths, t.File)
		}
		paths = append(paths, report.VPN.NotRead...)
	}
	return paths
}

// WatchedFiles are the programs of the VPN software (see collecting.Watched).
func (Collector) WatchedFiles(report *machinereport.Report) []string {
	files := []string{}
	for _, program := range report.VPNSoftware {
		files = append(files, program.Program)
	}
	return files
}
