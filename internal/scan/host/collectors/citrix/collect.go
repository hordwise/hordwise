// Package citrix reads what the settings of Citrix's agent (the Virtual Delivery Agent, VDA) say about TLS
// on a Windows machine (see package citrixreport).
//
// The names and the meaning of the settings come from Citrix's own page, "Enable TLS / DTLS on VDAs"
// (docs.citrix.com, release 2607, read on 2027-01-02). This has not been tried with the real agent, as the
// software was not to be had.
//
// The TLS is Windows' own (SChannel): a cipher suite is used only if both Windows and Citrix allow it. This
// package reports what is left of each, which needs SChannel's settings to have been read first.
package citrix

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/citrixreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

const (
	parentKey = `SYSTEM\CurrentControlSet\Control\Terminal Server\Wds`
	keyName   = "icawd"
	agentKey  = parentKey + `\` + keyName

	usualPort = 443
)

// versions are the values of SSLMinVersion, from 1.
var versions = []uint16{tlsreport.VersionSSL30, tlsreport.VersionTLS10, tlsreport.VersionTLS11, tlsreport.VersionTLS12, tlsreport.VersionTLS13}

// usualVersion is the oldest version allowed where nothing is set: TLS 1.0.
const usualVersion = 2

// The values of SSLCipherSuite. Citrix calls the sets "compliance modes".
const (
	setGOV = 1
	setCOM = 2
	setALL = 3
)

var setNames = map[uint64]string{setGOV: "GOV", setCOM: "COM", setALL: "ALL"}

// suite is a cipher suite that Citrix can use. It knows no others.
type suite struct {
	id uint16
	// oldest and newest are the versions of TLS that have it.
	oldest, newest uint16
	// sets are those it belongs to, and withFIPS those it belongs to only in Windows' FIPS mode.
	sets, withFIPS []uint64
}

var suites = []suite{
	{0x1302, tlsreport.VersionTLS13, tlsreport.VersionTLS13, []uint64{setALL, setGOV}, nil},      // TLS_AES_256_GCM_SHA384
	{0x1301, tlsreport.VersionTLS13, tlsreport.VersionTLS13, []uint64{setALL}, []uint64{setGOV}}, // TLS_AES_128_GCM_SHA256
	{0xC030, tlsreport.VersionTLS12, tlsreport.VersionTLS12, []uint64{setALL, setGOV}, nil},      // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
	{0xC028, tlsreport.VersionTLS12, tlsreport.VersionTLS12, []uint64{setALL, setGOV}, nil},      // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
	{0xC013, tlsreport.VersionSSL30, tlsreport.VersionTLS12, []uint64{setALL, setCOM}, nil},      // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
}

// Collector reads the settings of Citrix's agent. It holds nothing.
type Collector struct{}

var (
	_ collecting.Collecting = Collector{}
	_ collecting.Needing    = Collector{}
)

// Needs says that Windows' own TLS settings come first.
func (Collector) Needs() []string { return []string{collecting.SChannel} }

// Collect puts the settings in the report if this is Windows, with Citrix's agent.
func (Collector) Collect(report *machinereport.Report, _ string, _ *collecting.Workspace) {
	if report.Machine.OS != "windows" {
		return
	}
	if registry := sysconfig.SystemRegistry(); registry != nil {
		report.Citrix = read(registry, report.SChannel)
	}
}

// read gives the settings, or nil if the agent's key is not there. windows is nil if Windows' own settings
// could not be read, and then Citrix's alone decide.
func read(registry sysconfig.Registry, windows *windowsreport.SChannel) *citrixreport.Settings {
	if !slices.ContainsFunc(registry.SubKeys(parentKey), func(name string) bool { return strings.EqualFold(name, keyName) }) {
		return nil
	}
	found := &citrixreport.Settings{Versions: []settingreport.Algorithm{}, CipherSuites: []settingreport.Algorithm{}}
	if on, _ := registry.Integer(agentKey, "SSLEnabled"); on == 0 {
		return found
	}
	found.TLS, found.Port = true, usualPort
	if port, set := registry.Integer(agentKey, "SSLPort"); set {
		found.Port = scalar.Port(port)
	}
	// A number that Citrix does not document is taken for the usual one.
	oldest, _ := registry.Integer(agentKey, "SSLMinVersion")
	if oldest < 1 || oldest > uint64(len(versions)) {
		oldest = usualVersion
	}
	set, _ := registry.Integer(agentKey, "SSLCipherSuite")
	if setNames[set] == "" {
		set = setALL
	}
	found.OldestVersion, found.SuiteSet = tlsreport.VersionName(versions[oldest-1]), setNames[set]

	allowed := []uint16{} // the versions that Citrix and Windows both allow
	for _, version := range versions[oldest-1:] {
		if windowsAllowsVersion(windows, tlsreport.VersionName(version)) {
			allowed = append(allowed, version)
		}
	}
	usable := map[uint16]bool{} // those that have a cipher suite, too
	fips := sysconfig.WindowsFIPS(registry) == sysconfig.FIPSOn
	for _, suite := range suites {
		info := describe(suite.id)
		if !slices.Contains(suite.sets, set) && !(fips && slices.Contains(suite.withFIPS, set)) || !windowsAllowsSuite(windows, info.Name) {
			continue
		}
		used := false
		for _, version := range allowed {
			if version >= suite.oldest && version <= suite.newest {
				usable[version], used = true, true
			}
		}
		if used {
			found.CipherSuites = append(found.CipherSuites, settingreport.Algorithm{Name: info.Name, Primitives: tlsreport.CipherSuitePrimitives(info)})
		}
	}
	for _, version := range allowed {
		if usable[version] {
			found.Versions = append(found.Versions, settingreport.Algorithm{Name: tlsreport.VersionName(version), Primitives: tlsreport.VersionPrimitives(version)})
		}
	}
	return found
}

// describe gives what is known of a cipher suite in suites.
func describe(id uint16) tlsreport.CipherSuiteInfo {
	info, found := tlsreport.FindTLS13CipherSuite(id)
	if !found {
		info, _ = tlsreport.FindLegacyCipherSuite(id)
	}
	return info
}

// windowsAllowsVersion says whether Windows lets a server use a version. One that Windows uses only for a
// program that asks for it counts, as Citrix has a setting for the version.
func windowsAllowsVersion(windows *windowsreport.SChannel, name string) bool {
	return windows == nil || slices.ContainsFunc(windows.Protocols, func(e windowsreport.SChannelEntry) bool {
		return e.Name == name && e.Side == "server" && canBeUsed(e)
	})
}

// windowsAllowsSuite says the same of a cipher suite.
func windowsAllowsSuite(windows *windowsreport.SChannel, name string) bool {
	return windows == nil || slices.ContainsFunc(windows.CipherSuites, func(e windowsreport.SChannelEntry) bool {
		return e.Name == name && canBeUsed(e)
	})
}

func canBeUsed(e windowsreport.SChannelEntry) bool {
	return e.Status == windowsreport.StatusEnabled || e.Status == windowsreport.StatusOnRequest
}
