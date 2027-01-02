package vpn

// This file reads the settings of the VPN server that is part of Windows, Routing and Remote
// Access (RRAS). They are all in the registry, where every user may read them:
//
//   - Which types of VPN are on. Each is a "WAN Miniport", a network card that is not real, with
//     the number of connections it takes (WanEndpoints) and whether they may come from users
//     (EnableForRas) or from other networks (EnableForRouting).
//   - The policy for IKEv2 and for L2TP, if an administrator has set one (the PowerShell command
//     Set-VpnServerConfiguration -CustomPolicy). Its numbers are those of that command's choices,
//     none of which has ML-KEM.
//
// What was read and then compared with network scans: Windows Server 2022 and the Server 2028
// preview (build 29706). A setting counts from the next start of the service, which the scan
// cannot tell.
//
// PPTP needs this more than the others. With PPTP off, Windows still answers on its port, and only
// a call would show that nobody can connect.

import (
	"strconv"

	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/vpnreport"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// The registry keys read.
const (
	routingKey = `SYSTEM\CurrentControlSet\Services\RemoteAccess`
	sstpKey    = `SYSTEM\CurrentControlSet\Services\SstpSvc\Parameters`
	// networkCardsKey has a key for each network card, "0000" and on. Its name is that of
	// the class of network cards, the same on every machine.
	networkCardsKey = `SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}`
)

// serviceDisabled is the Start value of a service that is switched off.
const serviceDisabled = 4

// windowsTypes are the types of VPN: the miniport's device, whose name is the same in every
// language, and the keys of the type's settings and of its custom policy, if it has them.
var windowsTypes = []struct{ name, device, settings, policy string }{
	{vpnreport.TypeIKEv2, "ms_agilevpnminiport", `IKEV2`, `IKEv2CustomPolicy`},
	{vpnreport.TypeSSTP, "ms_sstpminiport", "", ""},
	{vpnreport.TypeL2TP, "ms_l2tpminiport", `L2TP`, `L2TPCustomPolicy`},
	{vpnreport.TypePPTP, "ms_pptpminiport", "", ""},
}

// readWindowsServer gives the server's settings, or nil if no type of VPN is on: the service can
// also be a router and nothing else.
func readWindowsServer(registry sysconfig.Registry, running bool) *vpnreport.WindowsServer {
	start, installed := registry.Integer(routingKey, "Start")
	if !installed || start == serviceDisabled {
		return nil
	}
	// It is 0 from when the server is taken away in Windows' own console.
	if role, set := registry.Integer(routingKey+`\Parameters`, "RouterType"); set && role == 0 {
		return nil
	}
	on := typesOn(registry)
	if len(on) == 0 {
		return nil
	}
	server := &vpnreport.WindowsServer{Running: running}
	for _, t := range windowsTypes {
		found := vpnreport.WindowsVPNType{Name: t.name, Enabled: on[t.device]}
		if t.settings != "" {
			key := routingKey + `\Parameters\` + t.settings
			if level, set := registry.Integer(key, "EncryptionType"); set {
				found.EncryptionLevel = nameOf(encryptionLevels, level)
			}
			found.CustomPolicy = readWindowsPolicy(registry, key+`\`+t.policy)
		}
		if https, set := registry.Integer(sstpKey, "UseHttps"); t.name == vpnreport.TypeSSTP && set && https == 0 {
			found.TLSElsewhere = true
		}
		server.Types = append(server.Types, found)
	}
	return server
}

// typesOn gives the devices of the types that take connections.
func typesOn(registry sysconfig.Registry) map[string]bool {
	on := map[string]bool{}
	for _, card := range registry.SubKeys(networkCardsKey) {
		key := networkCardsKey + `\` + card
		device, _ := registry.Strings(key, "MatchingDeviceId")
		if len(device) != 1 {
			continue
		}
		for _, t := range windowsTypes {
			connections, _ := registry.Integer(key, "WanEndpoints")
			users, _ := registry.Integer(key, "EnableForRas")
			networks, _ := registry.Integer(key, "EnableForRouting")
			if device[0] == t.device && connections > 0 && users+networks > 0 {
				on[t.device] = true
			}
		}
	}
	return on
}

// What the numbers in the registry mean, in the order of Set-VpnServerConfiguration's choices.
var (
	encryptionLevels = []string{"none", "optional", "required", "maximum"}
	policyEncryption = []string{"DES", "3DES", "AES-CBC (128-bit key)", "AES-CBC (192-bit key)", "AES-CBC (256-bit key)", "AES-GCM-16 (128-bit key)", "AES-GCM-16 (256-bit key)"}
	policyIntegrity  = []string{"MD5", "SHA-1", "SHA-256", "SHA-384"}
	// policyGroups are the key establishment methods by their IANA numbers: group 1, 2 and 14,
	// P-256, P-384 and group 24. The first choice is none.
	policyGroups = []int{0, 1, 2, 14, 19, 20, 24}
)

// nameOf gives a number's meaning. One that a later Windows may have is not hidden.
func nameOf(names []string, number uint64) string {
	if number < uint64(len(names)) {
		return names[number]
	}
	return "not known (" + strconv.FormatUint(number, 10) + ")"
}

// readWindowsPolicy reads a custom policy, nil if there is none.
func readWindowsPolicy(registry sysconfig.Registry, key string) *vpnreport.WindowsIPsecPolicy {
	group, set := registry.Integer(key, "DHGroup")
	if !set {
		return nil
	}
	policy := &vpnreport.WindowsIPsecPolicy{KeyEstablishment: ikereport.AlgorithmReport{Name: "not known (" + strconv.FormatUint(group, 10) + ")", Primitives: []string{}}}
	if group > 0 && group < uint64(len(policyGroups)) {
		policy.KeyEstablishment = ikereport.DescribeKeyEstablishment(policyGroups[group])
	}
	for _, part := range []struct {
		value string
		names []string
		into  *string
	}{
		{"EncryptionMethod", policyEncryption, &policy.Encryption},
		{"IntegrityMethod", policyIntegrity, &policy.Integrity},
	} {
		*part.into = "not known"
		if number, set := registry.Integer(key, part.value); set {
			*part.into = nameOf(part.names, number)
		}
	}
	return policy
}
