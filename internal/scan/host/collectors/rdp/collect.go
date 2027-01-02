// Package rdp reads what a Windows machine's settings let a client use to connect to its Remote
// Desktop: TLS, or the encryption that Remote Desktop had before it (see package rdpreport).
//
// The settings are in the registry, which every user may read. Measured on Windows Server 2022 and the
// Server 2028 preview, by what the server answered to every combination of them:
//
//   - Group policy has a key for them. A value there wins over the same one in the service's own.
//   - A machine that wants the login first (Network Level Authentication) accepts only TLS, whatever
//     the other settings say.
//   - Otherwise the security layer decides. 2 is TLS, 0 is Remote Desktop's own encryption, and 1 is
//     the client's choice of the two. With 1 and the lowest encryption level, there is no TLS.
//   - The encryption level says which ciphers its own encryption may use. FIPS mode allows Triple DES
//     alone. Windows reads a level from group policy, and FIPS mode, when the service starts.
package rdp

import (
	"slices"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/rdpreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

const (
	policyKey  = `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`
	serverKey  = `SYSTEM\CurrentControlSet\Control\Terminal Server`
	stationKey = serverKey + `\WinStations\RDP-Tcp`

	usualPort = 3389
)

// The values of SecurityLayer. 0 is Remote Desktop's own encryption.
const (
	layerChoice = 1
	layerTLS    = 2
)

// The values of MinEncryptionLevel. 2 ("client compatible") has the same ciphers as 1.
const (
	levelLow  = 1
	levelHigh = 3
	levelFIPS = 4
)

// Collector reads the settings of Remote Desktop. It holds nothing.
type Collector struct{}

var _ collecting.Collecting = Collector{}

// Collect puts the settings in the report if this is Windows, and it lets others connect.
func (Collector) Collect(report *machinereport.Report, _ string, _ *collecting.Workspace) {
	if report.Machine.OS != "windows" {
		return
	}
	if registry := sysconfig.SystemRegistry(); registry != nil {
		report.RemoteDesktop = read(registry)
	}
}

// read works out what a client can use, or gives nil if Remote Desktop is off.
func read(registry sysconfig.Registry) *rdpreport.Settings {
	// setting is the value that counts, from the policy or from the service's own key, or what Windows
	// does without either.
	setting := func(key, name string, otherwise uint64) uint64 {
		for _, from := range []string{policyKey, key} {
			if value, found := registry.Integer(from, name); found {
				return value
			}
		}
		return otherwise
	}
	if setting(serverKey, "fDenyTSConnections", 1) != 0 {
		return nil
	}

	found := &rdpreport.Settings{Port: usualPort, Ciphers: []settingreport.Algorithm{}}
	if port, set := registry.Integer(stationKey, "PortNumber"); set {
		found.Port = scalar.Port(port)
	}
	found.LoginFirst = setting(stationKey, "UserAuthentication", 0) != 0
	layer, level := setting(stationKey, "SecurityLayer", layerTLS), setting(stationKey, "MinEncryptionLevel", levelLow)
	if sysconfig.WindowsFIPS(registry) == sysconfig.FIPSOn {
		level = levelFIPS
	}
	if found.LoginFirst || layer >= layerTLS {
		found.TLS = true
		return found
	}
	found.TLS = layer == layerChoice && level > levelLow
	found.Ciphers = ciphers(level)
	return found
}

// ciphers are those that a level allows, the strongest first.
func ciphers(level uint64) []settingreport.Algorithm {
	allowed := []settingreport.Algorithm{rdpreport.TripleDES}
	if level <= levelHigh {
		allowed = append(allowed, rdpreport.RC4With128)
	}
	if level < levelHigh {
		allowed = append(allowed, rdpreport.RC4With56, rdpreport.RC4With40)
	}
	for i := range allowed {
		allowed[i].Primitives = slices.Clone(allowed[i].Primitives)
	}
	return allowed
}
