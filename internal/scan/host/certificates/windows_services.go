package certificates

// Which certificates Windows services use. Three places in the registry name
// them (IIS's FTP is a fourth, in a file: see iis_ftp.go), both by the certificate's SHA-1 thumbprint:
//
//   - Remote Desktop: HKLM\SYSTEM\CurrentControlSet\Control\Terminal
//     Server\WinStations\RDP-Tcp, value SSLCertificateSHA1Hash. Without it
//     Remote Desktop makes a self-signed certificate of its own (in the
//     "Remote Desktop" store, which is read like the others).
//   - HTTP.sys, the web server inside Windows that IIS, WinRM over HTTPS,
//     AD FS and others use: HKLM\SYSTEM\CurrentControlSet\Services\HTTP\
//     Parameters\SslBindingInfo (one key per address and port, such as
//     "0.0.0.0:443") and SslSniBindingInfo (per host name). Each holds the
//     certificate's hash in SslCertHash and the program's identifier in
//     AppId; those of IIS, SSTP and WinRM are known.
//
// Citrix's agent names its certificate in the same way, beside its other settings for TLS (see package
// collectors/citrix).
//
// RD Gateway, which passes Remote Desktop on from the internet, has no identifier of its own: it is a
// part of IIS. Its settings say which port it uses, and that it also listens on UDP, where it uses the
// same certificate for DTLS. (Windows' RADIUS server is another: see package npsconf.)
//
// In the registry, only these values are read. Whether a service is running is told in
// hostscan by the port it listens on.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// ServiceRegistry is a registry that can also read numbers.
type ServiceRegistry interface {
	SubKeys(key string) []string
	Binary(key, name string) (value []byte, found bool)
	// Number reads a REG_DWORD value.
	Number(key, name string) (value uint32, found bool)
	// Text reads a REG_SZ value.
	Text(key, name string) (value string, found bool)
}

// WindowsBinding is a service's use of a certificate, named by thumbprint.
type WindowsBinding struct {
	Service    string // "Remote Desktop", "IIS (HTTP.sys)"...
	Where      string // the registry key, or the file and site, that says so
	Thumbprint string // SHA-1, upper case hex; "" for Remote Desktop with no certificate chosen
	Port       int    // the port it listens on, if known
	UDP        bool   // whether that is a UDP port
	// Host is the host name of an SNI binding ("www.example.com" for
	// "www.example.com:443"): the binding answers only to that name.
	Host string
}

const (
	// The services' names in the report.
	remoteDesktop = "Remote Desktop"
	citrixDesktop = "Citrix desktop"
	iisService    = "IIS (HTTP.sys)"

	rdpKey       = `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
	citrixKey    = `SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\icawd`
	httpKey      = `SYSTEM\CurrentControlSet\Services\HTTP\Parameters`
	gatewayKey   = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\TerminalServerGateway\Config\Core`
	gatewayStart = `SYSTEM\CurrentControlSet\Services\TSGateway`
	iisAppID     = "4dc3e181-e14b-4a21-b022-59fc669b0914"
	sstpAppID    = "ba195980-cd49-458b-9e23-c84ee0adcd75" // Windows' own VPN server, over HTTPS
	winrmAppID   = "afebb9ad-9b97-4a91-9ab5-daf4d59122f6" // seen on Windows Server 2022 and the 2028 preview
	defaultRDP   = 3389
	sha1HashSize = 20
)

// ReadWindowsServices reads the thumbprints Remote Desktop and HTTP.sys are
// set to use.
func ReadWindowsServices(registry ServiceRegistry) []WindowsBinding {
	bindings := []WindowsBinding{}

	// Windows sets the port on every machine, but the hash only where someone
	// chose a certificate.
	hash, chosen := registry.Binary(rdpKey, "SSLCertificateSHA1Hash")
	chosen = chosen && len(hash) == sha1HashSize
	port, portSet := registry.Number(rdpKey, "PortNumber")
	if chosen || portSet {
		rdp := WindowsBinding{Service: remoteDesktop, Where: `HKLM\` + rdpKey, Port: defaultRDP}
		if portSet {
			rdp.Port = int(port)
		}
		if chosen {
			rdp.Thumbprint = strings.ToUpper(hex.EncodeToString(hash))
		}
		bindings = append(bindings, rdp)
	}

	if binding, found := readCitrix(registry); found {
		bindings = append(bindings, binding)
	}

	gateway := readGateway(registry)
	for _, folder := range []string{"SslBindingInfo", "SslSniBindingInfo"} {
		parent := httpKey + `\` + folder
		for _, name := range registry.SubKeys(parent) {
			key := parent + `\` + name
			// Current Windows names an SNI binding by a GUID and keeps its
			// host name and port in a value; older ones used them as the
			// key's name.
			if text, found := registry.Text(key, "HostnamePort"); found {
				name = text
			}
			hash, found := registry.Binary(key, "SslCertHash")
			if !found || len(hash) != sha1HashSize {
				continue
			}
			binding := WindowsBinding{
				Service:    httpService(registry, key),
				Where:      `HKLM\` + key,
				Thumbprint: strings.ToUpper(hex.EncodeToString(hash)),
				Port:       portOf(name),
			}
			if folder == "SslSniBindingInfo" {
				binding.Host = hostOf(name)
			}
			if gateway.on && binding.Service == iisService && binding.Port == gateway.port {
				binding.Service = "RD Gateway and IIS (HTTP.sys)"
				if gateway.udpPort != 0 && binding.Host == "" {
					bindings = append(bindings, WindowsBinding{Service: "RD Gateway (DTLS)", Where: `HKLM\` + gatewayKey,
						Thumbprint: binding.Thumbprint, Port: gateway.udpPort, UDP: true})
					gateway.udpPort = 0 // once, as IPv4 and IPv6 can each have a binding
				}
			}
			bindings = append(bindings, binding)
		}
	}
	return bindings
}

// readCitrix reads the certificate of Citrix's agent, if its TLS is on.
func readCitrix(registry ServiceRegistry) (binding WindowsBinding, found bool) {
	on, _ := registry.Number(citrixKey, "SSLEnabled")
	hash, _ := registry.Binary(citrixKey, "SSL Thumbprint")
	if on == 0 || len(hash) != sha1HashSize {
		return WindowsBinding{}, false
	}
	binding = WindowsBinding{Service: citrixDesktop, Where: `HKLM\` + citrixKey, Thumbprint: strings.ToUpper(hex.EncodeToString(hash)), Port: 443}
	if port, set := registry.Number(citrixKey, "SSLPort"); set {
		binding.Port = int(port)
	}
	return binding, true
}

// gateway is what RD Gateway's settings say.
type gateway struct {
	on      bool // it is installed, and not switched off
	port    int  // its HTTPS port
	udpPort int  // 0 if it does not use UDP
}

func readGateway(registry ServiceRegistry) gateway {
	const disabled = 4
	if start, found := registry.Number(gatewayStart, "Start"); !found || start == disabled {
		return gateway{}
	}
	setting := func(name string, otherwise uint32) int {
		if value, found := registry.Number(gatewayKey, name); found {
			otherwise = value
		}
		return int(otherwise)
	}
	found := gateway{on: true, port: setting("HttpsPort", 443)}
	if setting("IsUdpEnabled", 0) != 0 {
		found.udpPort = setting("UdpPort", 3391)
	}
	return found
}

// httpService names the program that owns an HTTP.sys binding, from its
// AppId (a GUID stored as 16 bytes).
func httpService(registry ServiceRegistry, key string) string {
	id, found := registry.Binary(key, "AppId")
	if !found || len(id) != 16 {
		return "HTTP.sys binding"
	}
	guid := fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(id[0:4]),
		binary.LittleEndian.Uint16(id[4:6]), binary.LittleEndian.Uint16(id[6:8]), id[8:10], id[10:16])
	switch guid {
	case iisAppID:
		return iisService
	case sstpAppID:
		return "SSTP VPN (Routing and Remote Access)"
	case winrmAppID:
		return "WinRM over HTTPS (Windows Remote Management)"
	}
	return "HTTP.sys binding (application " + guid + ")"
}

// portOf takes the port off the end of a binding's name: "0.0.0.0:443",
// "[::]:443" or "www.example.com:443".
func portOf(name string) int {
	port, err := strconv.Atoi(name[strings.LastIndex(name, ":")+1:])
	if err != nil {
		return 0
	}
	return port
}

// hostOf takes the port off the end of an SNI binding's name and gives what
// is left: "www.example.com:443" is "www.example.com".
func hostOf(name string) string {
	return name[:max(strings.LastIndex(name, ":"), 0)]
}

// AttachWindowsServices adds each binding to the certificate with that
// thumbprint among the machine's own, and reports a binding whose
// certificate is not among them.
func (r *Result) AttachWindowsServices(bindings []WindowsBinding) {
	// With no thumbprint set, Remote Desktop uses the certificate in its own
	// store (the self-signed one it makes for itself).
	rdpChosen, rdpPort := false, defaultRDP
	for _, binding := range bindings {
		if binding.Service == remoteDesktop {
			rdpChosen, rdpPort = binding.Thumbprint != "", binding.Port
		}
	}
	if !rdpChosen {
		for i := range r.Certificates {
			own := &r.Certificates[i]
			if own.Owner == "machine" && strings.HasSuffix(own.Store, `\Remote Desktop`) {
				own.Services = addService(own.Services, ServiceUse{Service: remoteDesktop, Port: rdpPort,
					Config: own.Store, Note: "No certificate is chosen, which means that Remote Desktop uses the one in this store."})
			}
		}
	}
	for _, binding := range bindings {
		if binding.Thumbprint == "" {
			continue // done above
		}
		attached := false
		for i := range r.Certificates {
			own := &r.Certificates[i]
			if own.Owner != "machine" || !strings.EqualFold(own.Thumbprint, binding.Thumbprint) {
				continue
			}
			use := ServiceUse{Service: binding.Service, Config: binding.Where, Port: binding.Port, UDP: binding.UDP, Host: binding.Host}
			own.Services = addService(own.Services, use)
			attached = true
		}
		if !attached {
			r.Problems = append(r.Problems, binding.Service+" ("+binding.Where+") is set to use the certificate with thumbprint "+
				binding.Thumbprint+", which is not in the machine's Personal, WebHosting or Remote Desktop store")
		}
	}
}
