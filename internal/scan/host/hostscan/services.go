package hostscan

// This file connects to the services listening on this machine and in its
// running containers, with the network scanner, for the collectors that ask.
// Which ports is their business (collecting.Probing), and what to make of the results is
// that of the subject that judges them.

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/vncreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/schannel"
	"github.com/hordwise/hordwise/internal/scan/host/containers"
	"github.com/hordwise/hordwise/internal/scan/host/running"
	"github.com/hordwise/hordwise/internal/scan/host/serviceconf"
	"github.com/hordwise/hordwise/internal/scan/scanner"
	"github.com/hordwise/hordwise/internal/util/connect"
)

// probeTimeout is how long each connection and reply may take. The services
// are on this machine, so they answer at once or not at all.
const probeTimeout = 3 * time.Second

// Any user can have a program listen that answers nothing, or very slowly, on as many ports
// as they like. probeLimit is how long one scan of a port may take, and probesLimit how long
// they may take together: what is left then is listed as not checked. Most take under a second.
const probeLimit = time.Minute

var probesLimit = 20 * time.Minute // tests make it shorter

// probeServices connects to the listening services and records what each
// accepted. They are done one at a time, to be gentle with them.
//
// root is where the configuration files are read from, to learn the host
// names a web server answers to on each port.
func probeServices(report *machinereport.Report, root string, processes *processreport.Result) {
	if processes == nil {
		if runtime.GOOS == "darwin" { // collectRunning has said so
			if service, listening := screenSharing(net.JoinHostPort("127.0.0.1", screenSharingPort)); listening {
				report.ServiceCheck = &servicereport.Check{Services: []servicereport.Service{service}}
			}
			return
		}
		report.Problems = append(report.Problems, "Hordwise did not check the listening services, as it could not read the running programs")
		return
	}
	check := &servicereport.Check{Services: []servicereport.Service{}}
	roots := []string{}
	targets := []collecting.ProbeTarget{}
	add := func(found []collecting.ProbeTarget, container, folder string, shared bool) {
		targets, roots = addTargets(targets, roots, found, container, folder, shared)
	}
	add(targetsOf(*processes), "", root, false)
	inContainers, leave := containerTargets(root, report)
	defer leave()
	for _, container := range inContainers {
		add(container.services, container.name, container.root, container.shared)
	}
	// The settings files that running services were told of, as names has its keys.
	named := map[string]serviceconf.Named{root + "|": serviceconf.NamedIn(processes.Processes)}
	for _, container := range inContainers {
		named[container.root+"|"+container.name] = container.named
	}
	// The sites that containers' labels give to Traefik, wherever it runs itself.
	fromLabels := serviceconf.TraefikLabelNames(containers.RunningLabels(root, serviceconf.IsTraefikLabel))
	started := time.Now()
	// Each folder's names are read once.
	names := map[string]map[int]*serviceconf.WebPort{}
	for i := range targets {
		service := &targets[i]
		if service.NotChecked != "" {
			continue
		}
		if time.Since(started) > probesLimit {
			service.NotChecked = servicereport.NoTimeLeft
			continue
		}
		if names[roots[i]+"|"+service.Container] == nil {
			names[roots[i]+"|"+service.Container] = webNames(roots[i], report.Certificates, service.Container, named[roots[i]+"|"+service.Container], map[string][]string{
				"Tomcat":      javaHomes(targets, roots, roots[i], service.Container, "Tomcat"),
				"Jetty":       javaHomes(targets, roots, roots[i], service.Container, "Jetty"),
				"WildFly":     javaHomes(targets, roots, roots[i], service.Container, "WildFly"),
				"Spring Boot": javaHomes(targets, roots, roots[i], service.Container, "Spring Boot"),
				"Quarkus":     javaHomes(targets, roots, roots[i], service.Container, "Quarkus"),
			})
		}
		// What a service sends is another program's choice, so a fault in
		// reading it is that service's alone.
		before := service.ReportService
		what := "checking the service on " + net.JoinHostPort(service.Address, strconv.Itoa(service.Port))
		if !guard(report, what, func() {
			refused := probeService(service, report.Machine.HostName)
			ports := names[roots[i]+"|"+service.Container]
			if len(fromLabels) > 0 && slices.Contains(service.Programs, serviceconf.TraefikProgram) {
				if ports[service.Port] == nil {
					ports[service.Port] = &serviceconf.WebPort{Port: service.Port}
				}
				ports[service.Port].Add(fromLabels)
			}
			if web := ports[service.Port]; web != nil {
				service.NamesSkipped = web.Skipped
				probeSites(service, web.Names, report.Machine.HostName, refused)
			}
		}) {
			service.ReportService = before
			service.NotChecked = "an internal error stopped the check (see PROBLEMS)"
		}
	}
	for _, target := range targets {
		check.Services = append(check.Services, target.ReportService)
	}
	report.ServiceCheck = check
	schannel.ServicesChecked(report)
}

// screenSharingPort is the port of macOS Screen Sharing, which cannot be changed.
const screenSharingPort = "5900"

// screenSharing checks macOS Screen Sharing at the address, the one service of a Mac that is looked for.
// Which programs listen is not read on macOS, but Apple's server says what it is by its version. Any
// other server there has no name. listening is false if nothing takes connections.
func screenSharing(address string) (service servicereport.Service, listening bool) {
	conn, err := connect.Dial(nil, "tcp", address, probeTimeout)
	if err != nil {
		return service, false
	}
	conn.Close()
	host, port, _ := net.SplitHostPort(address)
	target := collecting.ProbeTarget{ReportService: servicereport.Service{Transport: netreport.TransportTCP, Address: host,
		Programs: []string{processreport.UnknownProgram}, Protocol: netreport.ProtocolVNC}}
	target.Port, _ = strconv.Atoi(port)
	probeNamed(&target, "")
	if target.VNC != nil && target.VNC.ProtocolVersion == vncreport.AppleVersion {
		target.Programs, target.Application = []string{"screensharingd"}, "Screen Sharing"
	}
	return target.ReportService, true
}

// addTargets adds the services found in a container (or on the machine itself,
// container "") to those to connect to. roots has, for each, the folder its
// configuration is read from.
//
// shared is set for a container on this machine's network: its ports are the
// machine's too, and one already in the list is not done twice. If the list
// does not say whose it is, it is the container's. (In a network of its own,
// the same address and port is another service.)
func addTargets(targets []collecting.ProbeTarget, roots []string, found []collecting.ProbeTarget, container, folder string, shared bool) ([]collecting.ProbeTarget, []string) {
	for _, service := range found {
		service.Container = container
		same := -1
		if shared {
			same = slices.IndexFunc(targets, func(other collecting.ProbeTarget) bool {
				return other.Via == nil && other.Address == service.Address && other.Port == service.Port && other.Transport == service.Transport
			})
		}
		switch {
		case same < 0:
			targets, roots = append(targets, service), append(roots, folder)
		case slices.Equal(targets[same].Programs, []string{processreport.UnknownProgram}):
			targets[same], roots[same] = service, folder
		}
	}
	return targets, roots
}

// javaHomes lists the folders the servers of one kind ("Tomcat", "Jetty")
// among the services were started with, for one root and container.
func javaHomes(services []collecting.ProbeTarget, roots []string, root, container, application string) []string {
	homes := []string{}
	for i, service := range services {
		if service.Application == application && service.Home != "" && roots[i] == root && service.Container == container &&
			!slices.Contains(homes, service.Home) {
			homes = append(homes, service.Home)
		}
	}
	return homes
}

// targetsOf asks the collectors which of the programs' ports to connect to.
func targetsOf(processes processreport.Result) []collecting.ProbeTarget {
	found := []collecting.ProbeTarget{}
	for _, probing := range collecting.Offering[collecting.Probing](readers.Parts) {
		found = append(found, probing.Targets(processes)...)
	}
	return found
}

// containerServices are the services found in one running container, and
// where its files are.
type containerServices struct {
	name     string
	root     string
	services []collecting.ProbeTarget
	named    serviceconf.Named // the settings files its services were told of

	// shared is true if the container uses this machine's own network
	// (--network host), so that its ports are the machine's.
	shared bool
}

// containerTargets finds the services in the running containers (the
// machine's own scan only), and how to connect to each.
//
// A container usually has a network of its own, and its services are
// connected to from inside it (connect.Namespace): at its loopback for one
// open on every address, and at the address it listens on otherwise. They
// are not connected to from this machine, because the addresses in that
// network are the container's to choose: one that showed another machine's
// address would have the scan connect there, with this machine's reach, and
// record the answer as its own. From inside, a connection goes only where
// the container's own can. It also reaches containers this machine has no
// route to (Podman's without root, a network plugin's).
//
// A container whose network cannot be entered (which needs root) has its
// services listed as not checked. One on this machine's own network is
// connected to in the ordinary way.
//
// leave closes the networks that were opened; call it when the connecting
// is over.
func containerTargets(root string, report *machinereport.Report) (found []containerServices, leave func()) {
	opened := []*connect.Namespace{}
	leave = func() {
		for _, network := range opened {
			network.Close()
		}
	}
	if runtime.GOOS != "linux" || (root != "/" && root != "") {
		return nil, leave
	}
	for _, container := range containers.FindRunning() {
		processes, err := running.ReadContainer(container.Pid, serviceconf.NamedSettings())
		if err != nil {
			report.Problems = append(report.Problems, "Hordwise did not check the services of container "+container.Name+
				", as it could not read its programs ("+err.Error()+")")
			continue
		}
		services := targetsOf(processes)
		if len(services) == 0 {
			continue
		}
		// A port open to the container only (127.0.0.1) is not in the list.
		inContainer := containerServices{name: container.Name, root: container.Root, services: services, named: serviceconf.NamedIn(processes.Processes)}
		network, err := connect.OpenNamespace("/proc/" + strconv.Itoa(container.Pid) + "/ns/net")
		switch {
		case err != nil:
			for i := range services {
				if services[i].NotChecked == "" { // a reason of the port's own says more
					services[i].NotChecked = notEntered(err)
				}
			}
		case network.IsOurs():
			network.Close()
			inContainer.shared = true
		default:
			opened = append(opened, network)
			for i := range services {
				services[i].Via = network
			}
		}
		found = append(found, inContainer)
	}
	return found, leave
}

// notEntered says why a container's services were not connected to, given
// the error from opening its network.
func notEntered(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return "the container's network can only be entered as root"
	}
	return "the container's network could not be entered: " + err.Error()
}

// webNames gives what the configuration and the certificates say about each
// TLS port: the host names to try, and why others were left out. The
// configuration names come first (nginx and Apache say which port each is
// for). The names in the certificates the services use are added for the
// ports those services listen on: whatever the proxy, they are the names
// clients ask for.
func webNames(root string, certificates []certreport.MachineCertificate, container string, named serviceconf.Named, homes map[string][]string) map[int]*serviceconf.WebPort {
	names := map[int]*serviceconf.WebPort{}
	entry := func(port int) *serviceconf.WebPort {
		if names[port] == nil {
			names[port] = &serviceconf.WebPort{Port: port, Names: []string{}, Skipped: []string{}}
		}
		return names[port]
	}
	for _, port := range serviceconf.WebHosts(root, named) {
		port := port
		names[port.Port] = &port
	}
	for _, home := range homes["Tomcat"] { // read from the folder each was started with
		for _, port := range serviceconf.TomcatPorts(root, home) {
			entry(port.Port).Merge(port)
		}
	}
	for _, home := range homes["WildFly"] { // standalone.xml: the HTTPS listeners and their keystores
		for _, port := range serviceconf.WildFlyPorts(root, home) {
			entry(port.Port).Merge(port)
		}
	}
	for _, jar := range homes["Spring Boot"] { // the jar: settings in it and next to it
		for _, port := range serviceconf.SpringBootPorts(root, jar) {
			entry(port.Port).Merge(port)
		}
	}
	for _, jar := range homes["Quarkus"] { // quarkus-run.jar: settings in it, beside it, and Keycloak's keycloak.conf
		for _, port := range serviceconf.QuarkusPorts(root, jar) {
			entry(port.Port).Merge(port)
		}
	}
	for _, home := range homes["Jetty"] { // and the names in each keystore its settings open
		for _, port := range serviceconf.JettyPorts(root, home) {
			entry(port.Port).Merge(port)
		}
	}
	for _, certificate := range certificates {
		if certificate.Container != container { // a container's ports are its own
			continue
		}
		for _, use := range certificate.UsedBy {
			if use.Use != machinereport.UseListening {
				continue
			}
			for _, port := range use.Ports {
				entry(port).Add(certificate.DNSNames)
				if use.Host != "" { // a binding made for one name
					entry(port).Add([]string{use.Host})
				}
			}
		}
	}
	return names
}

// probeSites connects to a port again for each name its web server answers
// to, and keeps the answers that differ from the default's. already is the
// name the default was asked with.
//
// A server that serves only the sites it has names for (IIS with only SNI
// bindings, nginx with ssl_reject_handshake) turns the default away. Then
// refused is set: the first name that is answered takes the default's place,
// and the others are compared with it. A port that did not answer for any
// other reason, such as one that does not speak TLS, is left alone.
func probeSites(service *collecting.ProbeTarget, names []string, already string, refused bool) {
	if service.VNC != nil || service.TLS == nil && !refused { // VNC has no sites (see attempt)
		return
	}
	original := service.NotChecked
	unanswered := []string{} // said, not dropped: such a site is not one that answers like the default
	started := time.Now()
	for _, name := range names {
		if name == already { // the default was asked with this name
			continue
		}
		if time.Since(started) > 2*probeLimit {
			unanswered = append(unanswered, noAnswerFor(name, servicereport.NoTimeLeft))
			continue
		}
		if service.TLS == nil {
			service.NotChecked = ""
			probeNamed(service, name)
			if service.TLS == nil {
				unanswered = append(unanswered, noAnswerFor(name, service.NotChecked))
			}
			continue
		}
		other := *service
		other.TLS, other.NotChecked = nil, ""
		probeNamed(&other, name)
		switch {
		case other.TLS == nil:
			unanswered = append(unanswered, noAnswerFor(name, other.NotChecked))
		case !sameAnswer(service.TLS, other.TLS):
			service.Sites = append(service.Sites, servicereport.SiteResult{Name: name, TLS: other.TLS})
		}
	}
	if service.TLS == nil { // no name got an answer either: the first reason stands
		service.NotChecked = original
		return
	}
	service.NamesSkipped = append(service.NamesSkipped, unanswered...)
}

// sameAnswer says whether two scans of one port found the same thing. The
// name sent, whether a certificate is issued for it, and the session features
// are not compared: the first two follow from the difference being tried, and the
// last is slow to read and not about the site.
func sameAnswer(a, b *tlsreport.Report) bool {
	plain := func(r *tlsreport.Report) string {
		copied := *r
		copied.ServerNameSent, copied.SessionFeatures = "", nil
		copied.Certificates = slices.Clone(r.Certificates)
		for i := range copied.Certificates {
			copied.Certificates[i].NameNotCovered = ""
		}
		text, _ := json.Marshal(copied)
		return string(text)
	}
	return plain(a) == plain(b)
}

// probeService scans one port. The machine's name is sent as the server
// name first, as some servers answer only to a name, and if that gets
// nowhere the scan is made again without one. refused says the port did not
// answer either way (as opposed to answering, or not being TLS).
func probeService(service *collecting.ProbeTarget, hostName string) (refused bool) {
	// failure is why the first attempt got nowhere: the second, without a
	// name, can fail only because it has none.
	var failure string
	for _, name := range []string{hostName, ""} {
		done, why := attempt(service, name)
		if done {
			return false
		}
		if failure == "" {
			failure = why
		}
	}
	service.NotChecked = failure
	return true
}

// probeNamed scans one port with one server name, and records what it
// accepted or why not.
func probeNamed(service *collecting.ProbeTarget, name string) {
	if done, why := attempt(service, name); !done {
		service.NotChecked = why
	}
}

// attempt scans the port once with the given server name. It says whether
// that settled the matter (the service's result, or NotChecked, is set), and
// if not, why the attempt failed.
func attempt(service *collecting.ProbeTarget, name string) (done bool, failure string) {
	protocol := service.Protocol
	if service.Speaks != "" {
		protocol = service.Speaks
	}
	result, err := scanner.Scan(scanner.Options{
		Host: service.Address, Port: strconv.Itoa(service.Port), Protocol: protocol, ServerName: name, OnlyThisName: true, // (see probeService and probeSites)
		Timeout: probeTimeout, Limit: probeLimit, Via: service.Via,
		// Only this port: no web request, and no QUIC.
		RedirectCheck: scanner.RedirectOff, QUICCheck: scanner.QUICCheckOff,
		// Anything that greets as MySQL is left alone, unless it is
		// the database server itself, on loopback. Once is enough for a
		// port: what listens there does not change with the name sent. A
		// VNC scan needs no such look, as it reads the greeting first and
		// goes no further with any other.
		StopAtMySQL: !service.IsMySQLServer && service.Speaks == "" && protocol != netreport.ProtocolVNC,
	})
	if err == nil { // after an error the port may not have been listened to
		service.Speaks = result.Protocol
		if result.StartTLS != "" {
			service.Speaks = result.StartTLS
		}
	}
	switch {
	case errors.Is(err, scanner.ErrMySQLLeftAlone):
		// Not a second try either: that is one more counted connection.
		service.NotChecked = err.Error()
		return true, ""
	case errors.As(err, new(*scanner.GreetingError)): // the same whatever name is sent
		service.NotChecked = servicereport.UnknownProtocol
		return true, ""
	case err != nil:
		return false, err.Error()
	case result.VNC != nil:
		// Settled whatever it says, and never asked again with another name: VNC has no use for
		// one, and some servers block an address after five connections that do not log in.
		if len(result.VNC.SecurityTypes) == 0 {
			service.NotChecked = noSecurityTypes(result.VNC)
			return true, ""
		}
		service.ProtocolName, service.VNC, service.TLS = result.ProtocolName, result.VNC, result.TLS
		return true, ""
	case result.TLS == nil:
		service.NotChecked = "not TLS (" + result.ProtocolName + ")"
		return true, ""
	case result.TLS.OffersNoTLS():
		service.NotChecked = tlsreport.NoTLS
		return true, ""
	case !acceptedAVersion(result):
		return false, refused(result)
	}
	service.ProtocolName, service.TLS = result.ProtocolName, result.TLS
	return true, ""
}

// noSecurityTypes says why a VNC server showed nothing of what it offers.
func noSecurityTypes(report *vncreport.Report) string {
	if len(report.Problems) == 0 {
		return "the VNC server listed no security types"
	}
	// The server's own reason goes in brackets, as the sentence this ends in has a colon.
	if reason, found := strings.CutPrefix(report.Problems[0], vncreport.RefusedProblem+": "); found {
		return vncreport.RefusedProblem + " (" + reason + ")"
	}
	return report.Problems[0]
}

// acceptedAVersion says whether the scan got as far as a TLS version.
func acceptedAVersion(result *netreport.Service) bool {
	for _, version := range result.TLS.ProtocolVersions {
		if version.Supported {
			return true
		}
	}
	return false
}

// refused says that no TLS version was accepted, with what the scan saw
// ("server replied 454 TLS currently unavailable").
func refused(result *netreport.Service) string {
	text := servicereport.NoneAccepted
	if len(result.TLS.Problems) == 0 {
		return text
	}
	seen := result.TLS.Problems[0]
	if _, after, found := strings.Cut(seen, "the results may be incomplete: "); found {
		return text + ": " + after
	}
	if result.TLS.WhyNoTLSYet() != "" {
		return text + ": " + seen
	}
	return text
}

// noAnswerFor says that a port gave no result for one of its names, and why.
func noAnswerFor(name, why string) string {
	return "there was no result for " + name + " (" + why + ")"
}
