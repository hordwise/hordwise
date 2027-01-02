// Package scanner is the front door of hordwise. It looks up the target,
// works out which protocol the server speaks, runs the right scanner, and
// wraps the result in one report.
//
// The scanners are in the protocols folder, a package each:
//
//	tlsscan   - TLS (HTTPS and other TLS services)
//	starttls  - the plain-text start of services that switch to TLS on
//	            request (mail, LDAP, RDP and so on); tlsscan does the rest
//	ssh       - SSH
//	ike       - IKE (IPsec VPNs), over UDP
//	vnc       - VNC (remote desktop)
//	pptp      - PPTP VPN servers
//	smb       - file servers (SMB)
//	spice     - SPICE, the screens of virtual machines
//	rustdesk  - RustDesk, direct IP access and servers
//	citrix    - Citrix desktops, without TLS
//	oracle    - Oracle Database's plain (non-TLS) Oracle Net port; Oracle's
//	            TLS port (TCPS) is scanned by tlsscan
//	quic, dtls, openvpn
//	          - TLS carried inside another protocol
//
// Package protocol says what each has to offer, and scans.go has the table of which
// scans what.
package scanner

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/tlsport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
	"github.com/hordwise/hordwise/internal/scan/protocols/spice"
	"github.com/hordwise/hordwise/internal/scan/protocols/starttls"
	"github.com/hordwise/hordwise/internal/scan/protocols/tlsscan"
	"github.com/hordwise/hordwise/internal/util/connect"
	"github.com/hordwise/hordwise/internal/util/hostname"
)

// Protocol names, as used on the command line and in the report. The
// STARTTLS protocols (smtp, ldap, rdp and so on) are listed in the starttls
// package and can be used here too.
//
// The protocols a report can name (package netreport).
const (
	ProtocolAuto = "auto"
	ProtocolTLS  = netreport.ProtocolTLS

	// ProtocolQUIC is TLS 1.3 inside QUIC, over UDP (HTTP/3 and others).
	ProtocolQUIC = netreport.ProtocolQUIC

	// ProtocolDTLS is TLS over UDP (CoAP, some VPN data channels).
	ProtocolDTLS = netreport.ProtocolDTLS
)

// errCannotConnect marks the failure to reach a server at all, which decides
// whether a protocol over UDP is tried instead.
var errCannotConnect = errors.New("cannot connect")

// AllProtocols lists every value Options.Protocol accepts, for help text.
func AllProtocols() []string {
	names := []string{ProtocolAuto, ProtocolTLS}
	for _, scan := range scans { // the protocols with a part of the report of their own
		names = append(names, scan.Protocol())
	}
	for _, carrier := range carriers {
		names = append(names, carrier.Protocol())
	}
	for _, protocol := range starttls.Protocols() {
		names = append(names, protocol.Name)
	}
	return names
}

// Options says what to scan and how.
type Options struct {
	// Host is the host name or IP address to scan.
	Host string

	// Port is the TCP port, for example "443".
	Port string

	// Protocol is "auto" (work it out), "tls", "ssh", or a STARTTLS
	// protocol such as "smtp" (see AllProtocols).
	Protocol string

	// ServerName is the name to send in TLS Server Name Indication. If
	// empty, Host is used (unless it is an IP address). It is also the
	// domain for XMPP. Ignored for SSH.
	ServerName string

	// OnlyThisName is for a caller who wants to know what the server does for
	// ServerName and no other site: a TLS server that refuses the name is not
	// tried again without it.
	OnlyThisName bool

	// Timeout is how long to wait for each connection and reply.
	Timeout time.Duration

	// FollowRedirects says whether to scan the server an HTTPS redirect
	// points to, if it is in the same domain (see redirect.go). Without
	// it, the redirect is only reported.
	FollowRedirects bool

	// RedirectCheck says on which ports the web request is made after a
	// TLS scan (see redirect.go): RedirectAuto (or empty), RedirectOn or
	// RedirectOff.
	RedirectCheck string

	// QUICCheck says whether to scan the QUIC (HTTP/3) service an HTTPS
	// server advertises (see http3.go): QUICCheckOn (or empty) or
	// QUICCheckOff.
	QUICCheck string

	// OpenVPNKey is the shared key of an OpenVPN server that uses tls-auth
	// or tls-crypt (the --openvpn-key option). Other targets ignore it.
	// Only package openvpn knows its type. Leave it nil, not a nil
	// pointer, where there is none.
	OpenVPNKey any

	// Limit is how long the whole scan may go on making connections: 0 for
	// defaultLimit. What it has found by then is reported as incomplete.
	Limit time.Duration

	// Via is how every connection of the scan is opened (package connect):
	// nil for the ordinary way, from this machine's own network. The host
	// scan gives the way into a container's network, for a service there;
	// Host must then be an IP address.
	Via connect.Way

	// StopAtMySQL makes the scan stop, with ErrMySQLLeftAlone, if the server
	// greets as MySQL or MariaDB (see mysqlstop.go). The host scan sets it
	// for the ports it connects to, as one of them may be a proxy for a
	// database.
	StopAtMySQL bool

	// visited lists the servers ("host port") already scanned in a chain
	// of redirects. It is used only inside this package.
	visited []string

	// addresses are the IP addresses Host may be reached at, the best first.
	// It is empty until Scan looks the name up, and used only inside this
	// package.
	addresses []string

	// advertisedQUIC is set when the QUIC scan was asked for by a web
	// server's HTTP/3 advert (http3.go). Such a port is known to be QUIC,
	// so silence there is not followed by a DTLS check (see dtlsinstead.go).
	advertisedQUIC bool
}

// defaultLimit is far more than any server needs: most scans take seconds, and those of slow
// servers that limit connections a few minutes.
const defaultLimit = 20 * time.Minute

// Scan scans one server and reports what it saw. It passes no judgement on
// it: that is package judge's work. It returns an error only if the scan could not
// start at all (unknown host, nothing listening, and so on).
func Scan(options Options) (*netreport.Service, error) {
	started := time.Now()
	if options.Timeout == 0 {
		options.Timeout = 5 * time.Second
	}

	if options.Limit == 0 {
		options.Limit = defaultLimit
	}
	// A scan that this one leads to (a redirect, QUIC) is given this Way, and ends with it.
	options.Via = connect.Within(options.Via, options.Limit)

	// Look the host up once, so every connection goes to the same machine
	// even if the name has several addresses. chooseProtocol settles which of
	// them that is (see addresses.go); until then it is the first.
	if len(options.addresses) == 0 {
		addresses, err := lookUpHost(options.Host)
		if err != nil {
			return nil, err
		}
		options.addresses = addresses
	}

	report := &netreport.Service{
		Target:      netreport.Target{Host: options.Host, Port: scalar.ParsePort(options.Port), IPAddress: options.addresses[0]},
		ScanStarted: started.UTC().Truncate(time.Second),
	}

	// Detecting the protocol listens for the greeting itself, and one
	// connection does for both.
	detects := detectsByGreeting(options)
	if options.StopAtMySQL && !detects {
		if err := stopAtMySQL(options.Via, scannedAddress(report, options), options.Timeout); err != nil {
			return nil, err
		}
	}
	if err := chooseProtocol(report, options); err != nil {
		return nil, err
	}
	// By its greeting, or by the port number if it said nothing: a database
	// that is slow to greet is better left alone too.
	if options.StopAtMySQL && detects && report.StartTLS == starttls.MySQL {
		return nil, ErrMySQLLeftAlone
	}
	var err error
	if overUDP(report) {
		err = scanAtAnyAddress(report, options) // addresses.go
	} else {
		address := scannedAddress(report, options)
		err = runScan(report, options, address)
		if err == nil {
			recogniseSPICE(report, options, address) // spice.go
			err = retryOnLateGreeting(report, options, address)
		}
	}
	if err != nil && guessedByProbePort(options) {
		err = scanWithoutGuess(report, options, err)
	}
	if err != nil {
		return nil, err
	}
	confirmGuess(report)
	if report.StartTLS != "" && report.StartTLS != starttls.RDP && report.StartTLS != starttls.NoMachine && report.TLS != nil && acceptedAnyVersion(report.TLS) {
		report.TLS.Notes = append(report.TLS.Notes, plainNotTested)
	}
	// A protocol that can use either (OpenVPN) has said which already.
	report.Target.Transport = report.Transport()
	report.NoteName()
	if asked := hostname.ToAskFor(options.ServerName); report.TLS != nil && report.TLS.ServerNameSent == "" && report.Target.Name == "" && asked != options.Host {
		// The server refused the name, and was scanned without it. The result is
		// still that of the site asked for, not of the address on its own.
		report.Target.Name = asked
	}
	report.Coverage = serverCoverage(report, options) // coverage.go

	report.ScanDurationSeconds = scalar.Seconds(time.Since(started))
	return report, nil
}

// plainNotTested is the note of a service that starts without TLS and changes to it. The
// scan always asks for TLS, and never tries to go on without. (Remote Desktop is asked: see
// remotedesktop.go. NoMachine has nothing to ask, as its protocol has no way on but TLS.)
const plainNotTested = "Hordwise did not check whether the server also accepts connections without encryption."

// confirmGuess rewords how the protocol was detected, if it was taken from the port
// number and the server has answered in it since.
func confirmGuess(report *netreport.Service) {
	protocol, answered := report.Protocol, false
	switch {
	case report.StartTLS != "":
		protocol = report.StartTLS
		answered = report.TLS != nil && acceptedAnyVersion(report.TLS) || report.MSSQLStrict != nil || report.RDP != nil
	case report.PPTP != nil:
		answered = report.PPTP.ServerDetected
	case report.SMB != nil:
		answered = report.SMB.ServerDetected
	case report.Oracle != nil:
		answered = report.Oracle.ListenerDetected
	case report.RustDesk != nil:
		answered = report.RustDesk.ServerDetected
	case report.IKE != nil:
		answered = report.IKE.IKEv2Supported || report.IKE.IKEv1Detected || report.IKE.IKEv2Refused
	}
	if answered && report.ProtocolDetection == netreport.GuessedFromPort(protocol) {
		report.ProtocolDetection = netreport.ConfirmedFromPort(protocol)
	}
}

// detectsByGreeting says whether chooseProtocol will find the protocol by
// connecting and listening (detectProtocol), and not by what the user chose
// or the port number.
func detectsByGreeting(options Options) bool {
	return (options.Protocol == ProtocolAuto || options.Protocol == "") &&
		carriers.OnProbePort(options.Port) == nil && scans.OnUDPPort(options.Port) == nil
}

// chooseProtocol fills in the report's protocol, how it was chosen, and the
// service's name: from what the user asked for, or else by looking at the
// server (or its port number). It also settles which address of the host is
// scanned (report.Target.IPAddress), if the name has several.
func chooseProtocol(report *netreport.Service, options Options) error {
	// Which protocol?
	switch {
	case options.Protocol == ProtocolTLS || scans.Named(options.Protocol) != nil || carriers.Named(options.Protocol) != nil:
		report.Protocol = options.Protocol
		report.ProtocolDetection = netreport.ChosenProtocol(options.Protocol)
		if usesTCP(options.Protocol) {
			chooseAddress(report, options)
		}
	case starttls.IsSupported(options.Protocol):
		report.Protocol = ProtocolTLS
		report.StartTLS = options.Protocol
		report.ProtocolDetection = netreport.ChosenProtocol(options.Protocol)
		chooseAddress(report, options)
	case (options.Protocol == ProtocolAuto || options.Protocol == "") && carriers.OnProbePort(options.Port) != nil:
		// A protocol that cannot be told from others by connecting
		// (OpenVPN) is tried first on its usual port.
		report.Protocol = carriers.OnProbePort(options.Port).Protocol()
		report.ProtocolDetection = netreport.GuessedFromPort(report.Protocol)
	case (options.Protocol == ProtocolAuto || options.Protocol == "") && scans.OnUDPPort(options.Port) != nil:
		// A protocol that runs over UDP (IKE) cannot be detected by
		// connecting, so go by the port number.
		report.Protocol = scans.OnUDPPort(options.Port).Protocol()
		report.ProtocolDetection = netreport.GuessedFromPort(report.Protocol)
	case options.Protocol == ProtocolAuto || options.Protocol == "":
		protocol, startTLS, how, err := detectAtAnyAddress(report, options)
		switch {
		case err != nil && carriers.OnFallbackPort(options.Port) != nil && errors.Is(err, errCannotConnect):
			// Nothing answers over TCP, and this is a port that a
			// protocol over UDP (DTLS) usually uses.
			protocol, startTLS = carriers.OnFallbackPort(options.Port).Protocol(), ""
			how = netreport.ProtocolLabel(protocol) + ", assumed from the port number, as nothing answers over TCP" + netreport.ToChooseProtocol
		case err != nil:
			return err
		}
		report.Protocol = protocol
		report.StartTLS = startTLS
		report.ProtocolDetection = how
	default:
		return fmt.Errorf("the protocol %q is unknown. Use one of %s", options.Protocol, strings.Join(AllProtocols(), ", "))
	}

	nameService(report, options.Port)
	return nil
}

// nameService gives the report's protocol a readable name.
func nameService(report *netreport.Service, port string) {
	service, guessedFromPort := serviceLabel(report.Protocol, report.StartTLS, port)
	report.ProtocolName = service
	if guessedFromPort && !strings.Contains(report.ProtocolDetection, "port number") {
		report.ProtocolDetection += assumedFrom(service, port)
	}
}

// assumedFrom is the sentence that says that a service is known only by its port.
func assumedFrom(service, port string) string {
	name, _, _ := strings.Cut(service, " (")
	return ". " + name + " is assumed, as " + port + " is its usual port."
}

// guessedByProbePort says whether the protocol was taken from the port
// number alone, and another may be tried if it gets no answer. With a key
// for OpenVPN, the user means OpenVPN, so its failure is the answer.
func guessedByProbePort(options Options) bool {
	return (options.Protocol == ProtocolAuto || options.Protocol == "") &&
		carriers.OnProbePort(options.Port) != nil && options.OpenVPNKey == nil
}

// scanWithoutGuess detects the server as on any other port, after the
// protocol usual for this one (OpenVPN) got no answer: first is that
// failure.
func scanWithoutGuess(report *netreport.Service, options Options, first error) error {
	tried := carriers.OnProbePort(options.Port).Protocol()
	const hint = "an OpenVPN server that uses tls-auth or tls-crypt needs `--openvpn-key FILE`, as it answers only when given its key"

	protocol, startTLS, how, err := detectAtAnyAddress(report, options)
	if err != nil {
		return fmt.Errorf("%w. Nothing else was recognised either (%v). Note that %s", first, err, hint)
	}
	report.Protocol, report.StartTLS = protocol, startTLS
	report.ProtocolDetection = how + "; " + tried + " was tried first, as usual on this port, but was not answered"
	nameService(report, options.Port)
	if err := runScan(report, options, scannedAddress(report, options)); err != nil {
		return err
	}
	// A silent server is taken to be TLS. If it is not that either, a
	// report of nothing would hide what happened.
	if protocol == ProtocolTLS && startTLS == "" && !acceptedAnyVersion(report.TLS) {
		return fmt.Errorf("%w. It did not answer as a TLS server either. Note that %s", first, hint)
	}
	return nil
}

// runScan scans with the protocol chosen, and puts its results in the
// report.
func runScan(report *netreport.Service, options Options, address string) error {
	switch report.Protocol {
	case ProtocolTLS:
		s := &tlsscan.Scanner{
			Address:      address,
			Host:         options.Host,
			ServerName:   options.ServerName,
			OnlyThisName: options.OnlyThisName,
			Timeout:      options.Timeout,
			Via:          options.Via,
		}
		if report.StartTLS == starttls.MSSQL {
			// SQL Server: scan both ways of starting TLS.
			scanSQLServer(report, s)
			break
		}
		if report.StartTLS != "" {
			// XMPP needs a domain name: the --sni name, or else the host.
			domain := options.ServerName
			if domain == "" {
				domain = hostname.ToAskFor(options.Host)
			}
			protocol := report.StartTLS
			s.Prepare = func(conn net.Conn) (net.Conn, error) {
				return starttls.Negotiate(conn, protocol, domain)
			}
			s.ServerSpeaksFirst = starttls.ServerSpeaksFirst(protocol)
		}
		report.TLS = s.Scan()
		if report.StartTLS == starttls.RDP {
			scanRemoteDesktop(report, options, address) // it has more than TLS
			break
		}
		// A plain TLS server may be a web server that sends visitors
		// elsewhere: check (see redirect.go).
		if report.StartTLS == "" && acceptedAnyVersion(report.TLS) {
			checkHTTPS(report, options, address)
			if !nameAnyDesk(report, options.Port) {
				nameWebServer(report, options, address)
			}
			checkHTTP3(report, options)
		}
	default:
		target := protocol.Target{Address: address, Port: options.Port, Host: options.Host, ServerName: options.ServerName,
			Timeout: options.Timeout, Via: options.Via, Chosen: options.Protocol == report.Protocol, Key: options.OpenVPNKey}
		// A protocol with a part of the report of its own (scans.go).
		if scan := scans.Named(report.Protocol); scan != nil {
			scan.Scan(report, target)
		} else if carrier := carriers.Named(report.Protocol); carrier != nil {
			// A protocol that carries TLS (QUIC) fills in the TLS report.
			noAnswer, err := carrier.Scan(report, target)
			if err != nil {
				return err
			}
			if noAnswer && !options.advertisedQUIC {
				// Nothing spoke it: perhaps it is another carrier's
				// protocol (UDP 443 may be DTLS, not QUIC).
				for _, other := range carriers {
					if other != carrier && other.Instead(report, target) {
						break
					}
				}
			}
		}
	}
	return nil
}

// acceptedAnyVersion says whether a TLS scan got as far as a handshake
// with at least one TLS version.
func acceptedAnyVersion(report *tlsreport.Report) bool {
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			return true
		}
	}
	return false
}

// serviceLabel gives a readable name for what was scanned. The second
// result is true if the name is only a guess from the port number.
func serviceLabel(protocol string, startTLS string, port string) (string, bool) {
	if scan := scans.Named(protocol); scan != nil {
		return scan.Service(port), false
	}
	if carrier := carriers.Named(protocol); carrier != nil {
		return carrier.Service(port)
	}
	if startTLS != "" {
		if known, found := starttls.Named(startTLS); found {
			return known.Service, false // certain: that negotiation was really done
		}
		return strings.ToUpper(startTLS) + " (STARTTLS)", false
	}
	if label := tlsport.Lookup(port).Service; label != "" {
		return label, true
	}
	return "TLS", false
}

// detectProtocol works out what the server speaks. It returns the
// protocol ("tls", "ssh", "oracle", "pptp" or "smb"), the STARTTLS protocol if one is needed (or
// ""), and a short explanation of how it decided, for the report.
//
// It connects and waits briefly to see whether the server speaks first:
//
//   - SSH servers send a banner starting "SSH-" (found through the
//     protocols in scans, which say how their greeting starts).
//   - Mail and FTP servers send a greeting: "* OK" for IMAP, "+OK" for POP3,
//     and a "220" line for SMTP and FTP (told apart by the words in it, and
//     LMTP by the words or by port 24). NNTP greets with "200" or "201",
//     ManageSieve with its quoted capabilities and IRC with a NOTICE.
//   - TLS, LDAP, RDP, PostgreSQL, XMPP, Oracle, PPTP and SMB servers say
//     nothing. For these we go by the port number: 389 is LDAP, 3389 is
//     RDP, 1521 is Oracle Net, 1723 is PPTP, 445 is SMB, and so on. Any other silent server is assumed to be plain
//     TLS.
func detectProtocol(via connect.Way, address string, port string, timeout time.Duration) (string, string, string, error) {
	conn, err := connect.Dial(via, "tcp", address, timeout)
	if err != nil {
		return "", "", "", &connectError{address, err}
	}
	defer conn.Close()

	// Greetings arrive almost at once, so there is no need to wait the
	// full timeout. A server that greets later is found by
	// retryOnLateGreeting, if it then accepts no TLS handshake.
	if err := conn.SetReadDeadline(time.Now().Add(greetingWait(timeout))); err != nil {
		return "", "", "", err
	}

	// Read whatever the server sends first. An error here (usually the
	// wait running out) just means the server said nothing.
	buffer := make([]byte, 512)
	n, _ := conn.Read(buffer)
	if n == 0 {
		// A silent server on a port that is popular for other things too is asked, as the port says little.
		if hint, found := starttls.OnPort(int(scalar.ParsePort(port))); found && hint.SharedPort {
			if err := conn.SetDeadline(time.Now().Add(timeout)); err == nil && hint.Answers(conn) {
				return ProtocolTLS, hint.Name, netreport.ConfirmedFromPort(hint.Name), nil
			}
		}
	}
	return classifyGreeting(buffer[:n], port)
}

// silentDetection is how a server that sent nothing is described: it is
// taken to speak TLS first (see lateGreeting for when that is wrong).
const silentDetection = "TLS, found automatically (the server waited for the client to speak first)"

// classifyGreeting works out what a server speaks from the first bytes it
// sent (none, for a silent one), as detectProtocol returns it.
func classifyGreeting(buffer []byte, port string) (string, string, string, error) {
	greeting := string(buffer)
	firstLine := strings.TrimRight(strings.SplitN(greeting, "\n", 2)[0], "\r")

	const fromGreeting = ", found automatically from the server's greeting"
	startTLS, known := starttls.ByGreeting(starttls.Greeting{Text: greeting, Port: port})
	switch {
	case greeting == "":
		// A silent server: go by the port number.
		// Some VNC servers (x11vnc) wait before greeting, in case the client
		// is a web browser.
		if scan := scans.OnPort(port); scan != nil {
			return scan.Protocol(), "", netreport.GuessedFromPort(scan.Protocol()), nil
		}
		if hint, found := starttls.OnPort(int(scalar.ParsePort(port))); found && hint.ByPort && !hint.SharedPort {
			return ProtocolTLS, hint.Name, netreport.GuessedFromPort(hint.Name), nil
		}
		return ProtocolTLS, "", silentDetection, nil
	case sshreport.Refused(greeting):
		return "", "", "", fmt.Errorf("the SSH server refused the connection (%q). %s", firstLine, sshreport.RefusalAdvice)
	case strings.HasPrefix(greeting, "\x15\x03"):
		// A TLS "alert" (a refusal) sent before we said anything: a TLS
		// server that cannot work, such as Net-SNMP with no usable version.
		return ProtocolTLS, "", "TLS, found automatically (the server sent a TLS alert as soon as it was connected to)", nil
	case scans.ByGreeting(greeting) != nil:
		protocol := scans.ByGreeting(greeting).Protocol()
		return protocol, "", netreport.ProtocolLabel(protocol) + fromGreeting, nil
	case known && startTLS.Name == starttls.MySQL:
		return ProtocolTLS, starttls.MySQL, mysqlDetection(buffer), nil
	case known:
		return ProtocolTLS, startTLS.Name, netreport.ProtocolLabel(startTLS.Name) + fromGreeting, nil
	case strings.HasPrefix(greeting, "220"):
		return "", "", "", &GreetingError{fmt.Sprintf("the server greeted with %q, which could be SMTP, LMTP or FTP. To choose one, use `--protocol` with smtp, lmtp or ftp", firstLine)}
	}
	return "", "", "", &GreetingError{fmt.Sprintf("Hordwise did not recognise the server's greeting, %q. Use `--protocol` to name the protocol, such as smtp", firstLine)}
}

// GreetingError is that a server's greeting does not say which protocol it speaks. Its
// words advise an option of "scan", so the machine scan has words of its own.
type GreetingError struct{ words string }

func (e *GreetingError) Error() string { return e.words }

// mysqlDetection explains a MySQL/MariaDB detection, including the server
// version the greeting announced (MariaDB puts "MariaDB" in it).
func mysqlDetection(greeting []byte) string {
	_, version := starttls.LooksLikeMySQL(greeting)
	if version == "" {
		return "MySQL, found automatically from the server's greeting (a MySQL/MariaDB error message)"
	}
	return fmt.Sprintf("MySQL, found automatically from the server's greeting (server version %q)", version)
}

// recordHeader is the length of a TLS record's header, which is what a TLS
// probe reads first.
const recordHeader = 5

// lateGreetingWait is the longest to wait for a greeting that comes late.
const lateGreetingWait = 30 * time.Second

// retryOnLateGreeting is for a server that was taken to speak TLS because it
// said nothing for two seconds, and then accepted no TLS handshake. Some
// servers that speak first are slow to do it: a mail server may look up the
// client's address before it greets, which takes many seconds. The server is
// connected to again and given longer. If it greets, the greeting says what
// it speaks, and it is scanned as that. A server that is still silent is left
// as it was. A TLS server is never waited on this long, only one that has
// failed.
func retryOnLateGreeting(report *netreport.Service, options Options, address string) error {
	if report.ProtocolDetection != silentDetection || report.Protocol != ProtocolTLS ||
		report.StartTLS != "" || report.TLS == nil || acceptedAnyVersion(report.TLS) ||
		report.TLS.AnsweredWithAlert || // it speaks TLS, and refused
		slices.Contains(report.TLS.Problems, tlsscan.PlainHTTPProblem) { // a web server does not greet
		return nil
	}
	// The TLS probes may have been answered with the greeting already.
	buffer, waited := report.TLS.PlainTextStart, time.Duration(0)
	if len(buffer) <= recordHeader {
		// Or only its start: when a server hangs up on a TLS hello it did not
		// read, the rest of its greeting can be lost (it is on Windows). Listen
		// again, saying nothing.
		if whole, took := waitForGreeting(options.Via, address, options.Timeout); len(whole) > 0 {
			buffer, waited = whole, took
		}
	}
	if len(buffer) == 0 || buffer[0] == 0x15 || buffer[0] == 0x16 { // nothing, or TLS
		return nil
	}
	protocol, startTLS, how, err := classifyGreeting(buffer, options.Port)
	if err != nil {
		return fmt.Errorf("the server was silent at first, then sent a greeting that is not recognised: %w", err)
	}
	if options.StopAtMySQL && startTLS == starttls.MySQL {
		return ErrMySQLLeftAlone // a database slow to greet: do no more
	}
	report.Protocol, report.StartTLS, report.TLS = protocol, startTLS, nil
	if protocol == spice.Name { // it answered the TLS that was tried, and does not greet
		report.ProtocolDetection = fromItsAnswer
		nameService(report, options.Port)
		return runScan(report, options, address)
	}
	late := "which came late"
	if waited > 0 {
		late = fmt.Sprintf("which came %s after connecting", waited.Round(time.Second))
	}
	report.ProtocolDetection = fmt.Sprintf("%s, %s (the server was first taken to speak TLS, as it was silent at first)", how, late)
	nameService(report, options.Port)
	return runScan(report, options, address)
}

// waitForGreeting connects and waits up to lateGreetingWait for the server
// to speak first, returning what it sent and how long that took.
func waitForGreeting(via connect.Way, address string, timeout time.Duration) ([]byte, time.Duration) {
	conn, err := connect.Dial(via, "tcp", address, timeout)
	if err != nil {
		return nil, 0
	}
	defer conn.Close()
	started := time.Now()
	if conn.SetReadDeadline(started.Add(lateGreetingWait)) != nil {
		return nil, 0
	}
	buffer := make([]byte, 512)
	n, _ := conn.Read(buffer)
	return buffer[:n], time.Since(started)
}
