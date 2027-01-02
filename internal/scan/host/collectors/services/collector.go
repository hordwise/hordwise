// Package services chooses which of the machine's listening ports are connected to,
// and as what protocol, for the services subject (package subject/services). The
// connecting itself is done by hostscan/services.go, and the subject says what to make
// of the answers.
//
// Only a port or a program that Hordwise knows to speak TLS or VNC is connected
// to: probes sent to an unknown program could upset it. Every other port is
// listed as not checked. SSH is left out altogether, as the OpenSSH settings
// answer for it.
package services

import (
	"cmp"
	"net"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/spicereport"
	"github.com/hordwise/hordwise/internal/data/tlsport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/protocols/starttls"
	"github.com/hordwise/hordwise/internal/scan/protocols/vnc"
)

const (
	protocolAuto = "auto" // look at what the server says (scanner.ProtocolAuto)
	protocolTLS  = "tls"

	// windowsKernel is the program name given to ports Windows itself
	// listens on (HTTP.sys, which IIS and others use).
	windowsKernel = "System"
)

const (
	mySQLPort = 3306

	// The web pages of Proxmox VE. The program is Perl, which says nothing by itself, so that the
	// service has the name of the product.
	proxmoxPort    = 8006
	proxmoxProgram = "perl"
	proxmoxName    = "Proxmox VE"
)

// portProtocols says what is spoken on well-known ports.
var portProtocols = func() map[int]string {
	// Plain text first, then TLS.
	ports := map[int]string{}
	for _, protocol := range starttls.Protocols() {
		if protocol.SharedPort {
			continue // the program says what it is (tlsPrograms)
		}
		for _, port := range protocol.Ports {
			ports[port] = protocol.Name
		}
	}
	for _, port := range tlsport.Connected() { // TLS from the first byte
		ports[port] = protocolTLS
	}
	return ports
}()

// tlsPrograms are programs whose other ports are worth looking at, with
// what each is taken to speak there.
var tlsPrograms = map[string]string{
	"httpd-prefork": protocolAuto, "httpd-worker": protocolAuto, "httpd-event": protocolAuto, // SUSE's Apache
	"nginx": protocolAuto, "httpd": protocolAuto, "apache2": protocolAuto, "lighttpd": protocolAuto,
	"caddy": protocolAuto, "traefik": protocolAuto, "envoy": protocolAuto, "haproxy": protocolAuto,
	"dovecot": protocolAuto, "exim": protocolAuto, "exim4": protocolAuto, "slapd": protocolAuto,
	"proftpd": protocolAuto, "vsftpd": protocolAuto, "pure-ftpd": protocolAuto,
	"anydesk":  protocolAuto,                                                         // direct connections, with TLS
	"rustdesk": protocolAuto,                                                         // direct IP access, where it speaks first
	"nxd":      starttls.NoMachine, "nxhtd": protocolAuto, "nxhtd.bin": protocolAuto, // NoMachine, and its web pages
	"proxmox-backup-proxy": protocolTLS, // Proxmox Backup Server's web pages and API
	"mysqld":               protocolAuto, "mariadbd": protocolAuto, "postgres": starttls.Postgres,
}

// vncPrograms are VNC servers. They have other ports too (an X server's own, a web page for a viewer in
// Java), which is why only those where VNC is usual are connected to (isVNCPort).
//
// Saying at once that it is VNC saves listening for its greeting, which is a connection more: some
// servers block an address after five that do not log in.
var vncPrograms = map[string]bool{
	"xvnc": true, "xtigervnc": true, "x0vncserver": true, "x0tigervncserver": true, // TigerVNC
	"xtightvnc": true, "tvnserver": true, // TightVNC
	"winvnc": true, "winvnc4": true, // UltraVNC, and TigerVNC on Windows
	"vncserver": true, "vncserver-x11-core": true, "xvnc-core": true, "vncserverui": true, // RealVNC
	"x11vnc": true, "wayvnc": true, "krfb": true, "vino-server": true,
	"screensharingd": true, // macOS Screen Sharing
}

// isVNCPort says whether a port is one that VNC servers usually have: 5900 and the number of the screen.
func isVNCPort(port int) bool { return port >= 5900 && port <= 5999 }

// vncUsualPorts are those where a silent server is taken to be VNC, whatever the program is called.
var vncUsualPorts = vnc.Scanning{}.Ports()

// forwarders are the programs that pass connections on to containers. Each container has its own
// running copy, and two containers can have the same port at different addresses.
var forwarders = map[string]bool{"docker-proxy": true, "rootlessport": true, "pasta": true, "pasta.avx2": true}

// Collector chooses the ports. It holds nothing.
type Collector struct{}

var _ collecting.Probing = Collector{}

// listener is one address and port, and the programs listening there.
type listener struct {
	port              int
	ordinary          bool   // started by an ordinary user (Process.Ordinary)
	application, home string // the kind of Java server, if told
	address           string
	programs          []string // their file names, as the running programs report them
	paths             []string
}

// isSameService says whether a program that has the same port at another address is the
// listener's own: the same file, started by the same kind of user. It is one service then,
// listed once. A program known only by its name, as another user's is, may be any other.
//
// What listens for a container (forwarders) is the same only for IPv4 and IPv6 of one container
// that is open on every address. Those are recorded as the two loopback addresses.
func (l *listener) isSameService(path, address string, ordinary bool) bool {
	if path == filepath.Base(path) || l.ordinary != ordinary || !slices.Contains(l.paths, path) {
		return false
	}
	return !forwarders[programName(path)] || bothLoopbacks(address, l.address)
}

// bothLoopbacks says whether one address is 127.0.0.1 and the other ::1.
func bothLoopbacks(a, b string) bool {
	four, six := net.IPv4(127, 0, 0, 1).String(), net.IPv6loopback.String()
	return a == four && b == six || a == six && b == four
}

// Targets lists the listening ports, saying which to connect to and how.
func (Collector) Targets(processes processreport.Result) []collecting.ProbeTarget {
	listeners := []*listener{}
	add := func(port int, address, program, path, application, home string, ordinary bool) {
		// Two programs can have the same port at different addresses, and are then two
		// services. Any user can take a service's port at an address that it leaves free.
		at := slices.IndexFunc(listeners, func(l *listener) bool { return l.port == port && l.address == address })
		if at < 0 {
			at = slices.IndexFunc(listeners, func(l *listener) bool { return l.port == port && l.isSameService(path, address, ordinary) })
		}
		if at < 0 {
			at = len(listeners)
			listeners = append(listeners, &listener{port: port, address: address, ordinary: ordinary})
		}
		l := listeners[at]
		// IPv4 is preferred, so that the choice is the same whatever order the
		// programs come in.
		if better(address, l.address) {
			l.address = address
		}
		if application != "" {
			l.application, l.home = application, home
		}
		if !slices.Contains(l.programs, program) {
			l.programs = append(l.programs, program)
			l.paths = append(l.paths, path)
		}
	}
	// A process that could not be read still has a name and ports.
	for _, process := range slices.Concat(processes.Processes, processes.Unread) {
		for _, port := range process.Ports {
			add(port, process.Addresses[port], filepath.Base(process.Program), process.Program, process.Application, process.Home, process.Ordinary)
		}
	}
	for _, port := range processes.KernelPorts {
		add(port, processes.KernelAddresses[port], windowsKernel, windowsKernel, "", "", false)
	}

	slices.SortFunc(listeners, func(a, b *listener) int {
		return cmp.Or(cmp.Compare(a.port, b.port), cmp.Compare(a.address, b.address))
	})
	targets := []collecting.ProbeTarget{}
	for _, l := range listeners {
		port := l.port
		if port == 22 || slices.ContainsFunc(l.programs, isSSHServer) {
			continue
		}
		address := l.address
		if address == "" {
			address = "127.0.0.1"
		}
		sort.Strings(l.programs)
		target := collecting.ProbeTarget{Home: l.home, ReportService: servicereport.Service{
			Port: port, Transport: netreport.TransportTCP, Address: address, Programs: l.programs, Application: l.application}}
		// Its own server on loopback is safe to probe (see isMySQL).
		target.IsMySQLServer = slices.ContainsFunc(l.programs, isMySQL) && net.ParseIP(address).IsLoopback()
		switch protocol, known := portProtocols[port]; {
		case port == 80:
			target.NotChecked = servicereport.PlainHTTP
		case port == mySQLPort && !slices.ContainsFunc(l.programs, isMySQL):
			target.NotChecked = servicereport.MayBeBanned
		case slices.ContainsFunc(l.programs, isMySQL) && !net.ParseIP(address).IsLoopback():
			// A server open on every address is reached on loopback,
			// which it does not count.
			target.NotChecked = servicereport.WouldBeBanned
		case known:
			target.Protocol = protocol
		case port == proxmoxPort && slices.ContainsFunc(l.programs, func(program string) bool { return programName(program) == proxmoxProgram }):
			target.Protocol, target.Application = protocolTLS, proxmoxName
		case l.application != "":
			// A Java program known to be a web server, not any Java program:
			// the others (Kafka's, JMX's) are left alone.
			target.Protocol = protocolAuto
		case slices.ContainsFunc(l.programs, processreport.IsQEMU) && spicereport.UsualPort(port):
			// The screen of a virtual machine. QEMU's other ports are left alone: connecting to
			// one for debuggers stops the machine (see UsualPort).
			target.Protocol = protocolAuto
		case isVNCPort(port) && slices.ContainsFunc(l.programs, func(program string) bool { return vncPrograms[programName(program)] }):
			target.Protocol = netreport.ProtocolVNC
		case slices.Contains(vncUsualPorts, strconv.Itoa(port)):
			// Another VNC server, a container's, or macOS Screen Sharing, for which launchd listens.
			target.Protocol = protocolAuto
		case port == rustdeskreport.PortMain && slices.ContainsFunc(l.programs, func(program string) bool { return programName(program) == "hbbs" }):
			// A RustDesk server. Its port for a network test is left alone, as it is a console for
			// whoever connects from the machine itself.
			target.Protocol = "rustdesk"
		default:
			if target.Protocol = programProtocol(l.paths); target.Protocol == "" {
				target.NotChecked = servicereport.NotRecognised
			}
		}
		targets = append(targets, target)
	}
	return targets
}

// isMySQL says whether a program is the MySQL or MariaDB server. They shut
// out an address after enough connections that stop short, as a probe's do
// ("Host is blocked because of many connection errors"), but never count
// connections from loopback.
//
// On MySQL's port any other program is left alone, even on loopback: it may
// pass connections on (docker-proxy does, for a container's published port),
// and the server then counts them against this machine's address. Two scans
// blocked a machine from its own database that way (tried with MariaDB
// 12.3.4 in Docker with its host cache on).
func isMySQL(program string) bool {
	name := programName(program)
	return name == "mysqld" || name == "mariadbd"
}

// better says whether address is to be used rather than old.
func better(address, old string) bool {
	if address == "" || old == "" {
		return address != ""
	}
	six, oldSix := strings.Contains(address, ":"), strings.Contains(old, ":")
	if six != oldSix {
		return oldSix
	}
	return address < old
}

// programName is a program's name without its folder or ".exe", in lower
// case.
func programName(program string) string {
	return strings.TrimSuffix(strings.ToLower(filepath.Base(program)), ".exe")
}

func isSSHServer(program string) bool {
	name := programName(program)
	return name == "sshd" || name == "sshd-session"
}

// programProtocol says what the programs are taken to speak on a port that
// is not a well-known one; "" if none of them is known.
func programProtocol(paths []string) string {
	for _, path := range paths {
		// Postfix's listening program is called just "master".
		if programName(path) == "master" && strings.Contains(path, "postfix") {
			return protocolAuto
		}
		if protocol, found := tlsPrograms[programName(path)]; found {
			return protocol
		}
	}
	return ""
}
