// Package schannel reads SChannel's settings from the registry (reader.go, with
// read_windows.go for the real one) and puts them in the report's words (this
// file). They are judged from the report, by subject/schannel.
package schannel

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
)

// Collector reads SChannel's settings. It holds nothing.
type Collector struct{}

var (
	_ collecting.Collecting = Collector{}
	_ collecting.Watched    = Collector{}
)

// Collect reads SChannel's settings from the registry, for this Windows
// build, and puts them in the report. On other systems there is nothing to
// read and the report has no SChannel part.
func (Collector) Collect(report *machinereport.Report, root string, _ *collecting.Workspace) {
	s := readSystem(windowsBuild(report.Machine.OSVersion))
	if s == nil {
		return
	}
	report.SChannel = describe(s)
	// Programs use SChannel by loading its DLL.
	report.SChannel.DLL = dll(os.Getenv("SystemRoot"))
	report.Notes = append(report.Notes, settingsNote+scanNote)
}

// The note about SChannel's settings: what they cannot say, and then where to see it.
const (
	settingsNote = "SChannel's settings show what Windows allows. A program can still ask for less, as some older .NET Framework programs ask for TLS 1.0 only."
	scanNote     = " To see what a Windows service really accepts, such as Remote Desktop on port 3389 or IIS on port 443, scan it over the network."
	servicesNote = " The Listening services section shows what this machine's services accepted."
)

// ServicesChecked points the note at the services that this scan connected to, once any
// of them has answered over TLS. A scan over the network is then not needed.
func ServicesChecked(report *machinereport.Report) {
	if report.ServiceCheck == nil || !slices.ContainsFunc(report.ServiceCheck.Services, func(s servicereport.Service) bool { return s.TLS != nil }) {
		return
	}
	for i, note := range report.Notes {
		if note == settingsNote+scanNote {
			report.Notes[i] = settingsNote + servicesNote
		}
	}
}

// windowsBuild reads the build number from the Windows version
// ("26100.33650" gives 26100); 0 if it cannot be read.
func windowsBuild(version string) int {
	digits := 0
	for digits < len(version) && version[digits] >= '0' && version[digits] <= '9' {
		digits++
	}
	build, _ := strconv.Atoi(version[:digits])
	return build
}

// orEmpty turns nil into an empty list, so the JSON shows [] rather than
// null.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// describe turns SChannel's settings into the report's form, with the
// network scan's names and primitives (classified later, with everything
// else).
func describe(s *SChannel) *windowsreport.SChannel {
	described := &windowsreport.SChannel{
		WindowsBuild: s.Build, Protocols: []windowsreport.SChannelEntry{},
		CipherSuites: []windowsreport.SChannelEntry{}, CipherSuitesFrom: s.CipherSuitesFrom,
		Groups: []windowsreport.SChannelEntry{}, GroupsFrom: s.GroupsFrom,
		SignatureSchemes: []windowsreport.SChannelEntry{}, SignatureSchemesFrom: s.SignatureSchemesFrom,
		KeySizes: []windowsreport.SChannelKeySize{}, OtherSettings: s.OtherSettings, RegistryKeys: s.Keys,
	}
	entry := func(setting SChannelSetting, name string, primitives []string) windowsreport.SChannelEntry {
		e := windowsreport.SChannelEntry{Name: name, Side: setting.Side, Status: setting.Status, Setting: setting.Setting, Primitives: orEmpty(primitives)}
		if name != setting.Name {
			e.WindowsName = setting.Name
		}
		return e
	}
	for _, p := range s.Protocols {
		described.Protocols = append(described.Protocols, entry(p, p.Name, p.Primitives))
	}
	for _, suite := range s.CipherSuites {
		name, _, primitives, _ := tlsreport.CipherSuiteByName(suite.Name)
		described.CipherSuites = append(described.CipherSuites, entry(suite, name, primitives))
	}
	for _, group := range s.Groups {
		name, primitives, _ := tlsreport.WindowsGroupByName(group.Name)
		described.Groups = append(described.Groups, entry(group, name, primitives))
	}
	for _, scheme := range s.SignatureSchemes {
		name, primitives, _ := tlsreport.SignatureSchemeByName(scheme.Name)
		described.SignatureSchemes = append(described.SignatureSchemes, entry(scheme, name, primitives))
	}

	// Key sizes get primitives only when suites that use them can be
	// used: with no Diffie-Hellman suite on, the Diffie-Hellman minimum
	// does not matter.
	usable := func(prefix string) bool {
		for _, suite := range s.CipherSuites {
			if strings.HasPrefix(strings.ToUpper(suite.Name), prefix) && suite.Status != StatusDisabled {
				return true
			}
		}
		return false
	}
	for _, size := range s.KeySizes {
		keySize := windowsreport.SChannelKeySize{Name: size.Name, Bits: size.Bits, Setting: size.Setting, Primitives: []string{}}
		switch {
		case strings.HasPrefix(size.Name, "Diffie-Hellman") && usable("TLS_DHE_"):
			keySize.Primitives = []string{tlsreport.FFDHPrimitive(size.Bits)}
		case strings.HasPrefix(size.Name, "RSA") && usable("TLS_RSA_"):
			keySize.Primitives = certinfo.KeyPrimitives("RSA", size.Bits, "")
		}
		described.KeySizes = append(described.KeySizes, keySize)
	}
	return described
}

// dll is where SChannel's DLL is, under the Windows folder.
func dll(systemRoot string) string {
	if systemRoot == "" {
		return ""
	}
	return filepath.Join(systemRoot, "System32", "schannel.dll")
}

// WatchedFiles is SChannel's DLL (see collecting.Watched).
func (Collector) WatchedFiles(report *machinereport.Report) []string {
	if report.SChannel == nil {
		return nil
	}
	return []string{report.SChannel.DLL}
}
