package kerberos

// This file reads what Windows' own Kerberos allows, from the registry. Every user may read it.
//
// Two keys can hold the setting. Group policy writes the first, which wins. The second counts only
// without it. Measured on Windows Server 2022 and the Server 2028 preview, by what they asked a
// domain controller for:
//
//   - A value of 0, or one with no type that Windows knows, is the same as none.
//   - The bits for the types with SHA-2 (0x40 and 0x80), and group policy's "future types", add
//     nothing yet.
//   - A change counts for new tickets once policy is refreshed, and for the machine's own login
//     after a restart.

import (
	"github.com/hordwise/hordwise/internal/data/report/kerberosreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

const (
	policyKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters`
	systemKey = `SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters`

	// kdcKey is the Kerberos server's service. Only a domain controller has it.
	kdcKey = `SYSTEM\CurrentControlSet\Services\Kdc`

	// hive starts a key's name in the report.
	hive = `HKLM\`

	// serviceDisabled is the Start value of a service that is switched off.
	serviceDisabled = 4
)

// Windows builds with known defaults. 14393 (Server 2016), 17763, 20348, 26100 and 26300 (Windows 11)
// allow the same, and the builds between them are taken to do so too. What a build between
// lastWithRC4 and firstWithoutRC4 allows is not known.
const (
	firstMeasured   = 14393
	lastWithRC4     = 26300
	firstWithoutRC4 = 29706 // the Server 2028 preview

	// firstWithoutDES is Server 2025 and Windows 11 24H2, from which Microsoft removed DES.
	firstWithoutDES = 26100
)

// The bits of a setting (MS-KILE, "Supported Encryption Types Bit Flags").
const (
	bitDESCRC      = 0x01
	bitDESMD5      = 0x02
	bitRC4         = 0x04
	bitAES128      = 0x08
	bitAES256      = 0x10
	bitAES256Inner = 0x20 // AES for the session's key, whatever encrypts the ticket
)

// windowsTypes are the types behind the bits, the strongest first. RC4 stands for its export form
// too, which comes with it.
var windowsTypes = []struct {
	bit  uint64
	kind settingreport.Algorithm
}{
	{bitAES256, settingreport.Algorithm{Name: "aes256-cts-hmac-sha1-96", Primitives: []string{"AES-256", "HMAC-SHA-1"}}},
	{bitAES256Inner, settingreport.Algorithm{Name: "aes256-cts-hmac-sha1-96-sk", Primitives: []string{"AES-256", "HMAC-SHA-1"}}},
	{bitAES128, settingreport.Algorithm{Name: "aes128-cts-hmac-sha1-96", Primitives: []string{"AES-128", "HMAC-SHA-1"}}},
	{bitRC4, settingreport.Algorithm{Name: "arcfour-hmac", Primitives: []string{"RC4", "HMAC-MD5"}}},
	{bitDESMD5, settingreport.Algorithm{Name: "des-cbc-md5", Primitives: []string{"DES", "MD5"}}},
	{bitDESCRC, settingreport.Algorithm{Name: "des-cbc-crc", Primitives: []string{"DES"}}},
}

// typesIn are the types that a value allows in this build, none if it has no known one.
func typesIn(value uint64, build int) []settingreport.Algorithm {
	if build >= firstWithoutDES {
		value &^= bitDESCRC | bitDESMD5
	}
	types := []settingreport.Algorithm{}
	for _, t := range windowsTypes {
		if value&t.bit != 0 {
			types = append(types, settingreport.Algorithm{Name: t.kind.Name, Primitives: append([]string{}, t.kind.Primitives...)})
		}
	}
	return types
}

// defaultTypes are those that a build allows where nothing is set, none if that is not known.
func defaultTypes(build int) []settingreport.Algorithm {
	switch {
	case build >= firstWithoutRC4:
		return typesIn(bitAES256|bitAES128, build)
	case build >= firstMeasured && build <= lastWithRC4:
		return typesIn(bitAES256|bitAES128|bitRC4, build)
	}
	return []settingreport.Algorithm{}
}

// collectWindows puts Windows' settings in the report. What Windows allows by default is there only
// for a machine in a domain (inDomain), as few others use Kerberos.
func collectWindows(report *machinereport.Report, registry sysconfig.Registry, build int, inDomain bool) {
	if allowed, found := windowsSetting(registry, build); found {
		report.Kerberos = append(report.Kerberos, allowed)
	} else if inDomain {
		report.Kerberos = append(report.Kerberos, kerberosreport.Setting{Name: kerberosreport.WindowsAllowed, Default: true, Types: defaultTypes(build)})
	}

	start, server := registry.Integer(kdcKey, "Start")
	if !server || start == serviceDisabled {
		return
	}
	assumed := kerberosreport.Setting{Name: kerberosreport.WindowsAssumed, Server: true, Default: true, Types: []settingreport.Algorithm{}}
	value, _ := registry.Integer(kdcKey, kerberosreport.WindowsAssumed)
	if types := typesIn(value, build); len(types) > 0 {
		assumed.File, assumed.Default, assumed.Types = hive+kdcKey, false, types
	}
	report.Kerberos = append(report.Kerberos, assumed)
}

// windowsSetting reads what an administrator allows the machine, from the key that counts.
func windowsSetting(registry sysconfig.Registry, build int) (kerberosreport.Setting, bool) {
	for _, key := range []string{policyKey, systemKey} {
		value, _ := registry.Integer(key, kerberosreport.WindowsAllowed)
		// Only a domain controller's own setting goes by the bit for session keys.
		if types := typesIn(value&^bitAES256Inner, build); len(types) > 0 {
			return kerberosreport.Setting{Name: kerberosreport.WindowsAllowed, File: hive + key, Types: types}, true
		}
	}
	return kerberosreport.Setting{}, false
}
