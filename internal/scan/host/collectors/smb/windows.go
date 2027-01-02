// Package smb reads which versions and ciphers Windows' file sharing (SMB) allows, from the
// registry. Every user may read it.
//
// Measured on Windows Server 2022 and the Server 2028 preview, by what the server answered and
// what the client offered, and on Server 2016, 2019 and 2025 with nothing set:
//
//   - Group policy has a key for each side. A value there wins over the same one in the service's
//     own key, once the service is restarted.
//   - SMB 1 has a driver for each side, which is there only if that part of Windows is installed.
//     Without a setting, an installed one is on.
//   - The lowest and highest version can be set from Server 2025. Server 2022 ignores those settings.
//   - SMB 3.0 can encrypt only with AES-128-CCM. If the list of ciphers leaves that out, SMB 3.0
//     still works, without encryption.
package smb

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

const (
	services = `SYSTEM\CurrentControlSet\Services\`
	policies = `SOFTWARE\Policies\Microsoft\Windows\`

	// serviceDisabled is the Start value of a service or driver that is switched off.
	serviceDisabled = 4
)

// The first builds of Windows with each setting or algorithm.
const (
	firstWithAES256   = 20348 // Server 2022, and Windows 11: AES-256, a list of ciphers, and a choice of signing
	firstWithVersions = 26100 // Server 2025, and Windows 11 24H2: a lowest and a highest version
)

// The numbers of the versions (MS-SMB2, "DialectRevision").
const (
	smb202 = 0x0202
	smb210 = 0x0210
	smb300 = 0x0300
	smb302 = 0x0302
	smb311 = 0x0311
)

// cipher128CCM is the one cipher that SMB 3.0 has.
const cipher128CCM = "AES_128_CCM"

// ciphers are the names that the settings use.
var ciphers = map[string]settingreport.Algorithm{
	"AES_128_GCM": {Name: "AES-128-GCM", Primitives: []string{"AES-128", "GCM"}},
	cipher128CCM:  {Name: "AES-128-CCM", Primitives: []string{"AES-128", "CCM"}},
	"AES_256_GCM": {Name: "AES-256-GCM", Primitives: []string{"AES-256", "GCM"}},
	"AES_256_CCM": {Name: "AES-256-CCM", Primitives: []string{"AES-256", "CCM"}},
}

// side is where the settings of one side are.
type side struct {
	server  bool
	service string // also the name of its keys
	smb1    string // the driver of SMB 1
	smb2    string // the driver of SMB 2 and 3
	require string // the setting that makes encryption a must
}

var sides = []side{
	// A server that wants encryption also lets in clients that cannot encrypt if it is told not
	// to refuse them (RejectUnencryptedAccess).
	{server: true, service: "LanmanServer", smb1: "srv", smb2: "srv2", require: "EncryptData"},
	{server: false, service: "LanmanWorkstation", smb1: "mrxsmb10", smb2: "mrxsmb20", require: "RequireEncryption"},
}

// collectWindows puts both sides in the report. One whose service is switched off is left out.
func collectWindows(report *machinereport.Report, registry sysconfig.Registry, build int) {
	for _, s := range sides {
		if !isOn(registry, s.service) {
			continue
		}
		if found := s.read(registry, build); len(found.Versions) > 0 {
			report.SMB = append(report.SMB, found)
		}
	}
}

// isOn says whether a service or a driver is installed, and not switched off.
func isOn(registry sysconfig.Registry, name string) bool {
	start, found := registry.Integer(services+name, "Start")
	return found && start != serviceDisabled
}

func (s side) keys() []string {
	return []string{policies + s.service, services + s.service + `\Parameters`}
}

// integer reads a setting from the key that counts, or gives what Windows does without it.
func (s side) integer(registry sysconfig.Registry, name string, otherwise uint64) uint64 {
	for _, key := range s.keys() {
		if value, found := registry.Integer(key, name); found {
			return value
		}
	}
	return otherwise
}

// read works out what one side allows.
func (s side) read(registry sysconfig.Registry, build int) smbreport.Side {
	found := smbreport.Side{Server: s.server, Versions: []settingreport.Algorithm{}, Ciphers: []settingreport.Algorithm{}}

	lowest, highest := uint64(0), uint64(0xffff)
	if build >= firstWithVersions {
		lowest, highest = s.integer(registry, "MinSmb2Dialect", lowest), s.integer(registry, "MaxSmb2Dialect", highest)
	}
	on := isOn(registry, s.smb2) && !(s.server && s.integer(registry, "SMB2", 1) == 0)
	// allowed says whether any of these versions is.
	allowed := func(versions ...uint64) bool {
		return on && slices.ContainsFunc(versions, func(v uint64) bool { return v >= lowest && v <= highest })
	}
	add := func(name string, signing ...string) {
		found.Versions = append(found.Versions, settingreport.Algorithm{Name: name, Primitives: signing})
	}

	if allowed(smb311) {
		signing := []string{"AES-CMAC"}
		if build >= firstWithAES256 {
			signing = []string{"AES-GMAC", "AES-CMAC", "HMAC-SHA-256"}
		}
		add(smbreport.Version311, signing...)
	}
	if allowed(smb300, smb302) {
		add(smbreport.Version30, "AES-CMAC")
	}
	if allowed(smb202, smb210) {
		add(smbreport.Version2, "HMAC-SHA-256")
	}
	if isOn(registry, s.smb1) && !(s.server && s.integer(registry, "SMB1", 1) == 0) {
		add(smbreport.Version1, "MD5")
	}

	for _, name := range s.cipherNames(registry, build) {
		if allowed(smb311) || name == cipher128CCM && allowed(smb300, smb302) {
			c := ciphers[name]
			found.Ciphers = append(found.Ciphers, settingreport.Algorithm{Name: c.Name, Primitives: slices.Clone(c.Primitives)})
		}
	}
	found.EncryptionRequired = s.integer(registry, s.require, 0) != 0 && !(s.server && s.integer(registry, "RejectUnencryptedAccess", 1) == 0)
	return found
}

// cipherNames are the ciphers allowed, the preferred first: those of the setting, or Windows' own.
func (s side) cipherNames(registry sysconfig.Registry, build int) []string {
	if build < firstWithAES256 {
		return []string{"AES_128_GCM", cipher128CCM}
	}
	for _, key := range s.keys() {
		values, _ := registry.Strings(key, "CipherSuiteOrder")
		names := []string{}
		for _, value := range values {
			// Windows' own commands leave an empty one at the end.
			name := strings.ToUpper(strings.TrimSpace(value))
			if _, known := ciphers[name]; known && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		if len(names) > 0 {
			return names
		}
	}
	return []string{"AES_128_GCM", cipher128CCM, "AES_256_GCM", "AES_256_CCM"}
}
