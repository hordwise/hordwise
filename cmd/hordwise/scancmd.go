package main

// "hordwise scan", which scans one server or a list of them, and is also
// what "hordwise HOST PORT" does.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/render/output"
	"github.com/hordwise/hordwise/internal/scan/machineid"
	"github.com/hordwise/hordwise/internal/scan/protocols/openvpn"
	"github.com/hordwise/hordwise/internal/scan/scanner"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// scanOptions are the options of a scan.
type scanOptions struct {
	printOptions
	saveOptions

	timeout         time.Duration
	serverName      string // --sni
	protocol        string
	openVPNKeyFile  string
	followRedirects bool
	redirectCheck   string
	quicCheck       string

	targetsFile string
	parallel    int
}

// scanCommand makes the scan command, under the name use gives: "scan", or
// the program's own for the short form (commands.go).
func scanCommand(use string) *cobra.Command {
	o := &scanOptions{}
	command := &cobra.Command{
		Use:   use,
		Short: "Scan a service, or a list of services",
		Long: "Scan a service's cryptography: give its host and port (or host:port), or a\n" +
			"list of services with --targets.",
		Example: "  hordwise scan example.com 443\n" +
			"  hordwise scan example.com 443 --full\n" +
			"  hordwise scan --targets services.txt --format html > services.html",
	}
	command.RunE = func(command *cobra.Command, args []string) error { return o.run(command, args) }
	if strings.HasPrefix(use, "scan ") {
		command.Annotations = map[string]string{secondUsage: "--targets FILE"}
	}

	flags := newFlags(command)
	o.printOptions.addTo(flags, fullHelp, formatHelp)
	o.saveOptions.addTo(flags, "a `NAME` for the network scanned, saved with each result. It keeps networks that use the same private addresses apart",
		"the `NAME` to save for the scanning machine, in place of its host name")
	flags.StringVar(&o.targetsFile, "targets", "", "scan every service listed in this `FILE`, one \"host port\" to a line; - reads standard input")
	flags.IntVar(&o.parallel, "parallel", 4, "with --targets, how many to scan at once")
	flags.StringVar(&o.protocol, "protocol", scanner.ProtocolAuto, "what the service speaks: "+strings.Join(scanner.AllProtocols(), ", "))
	flags.DurationVar(&o.timeout, "timeout", 5*time.Second, "how long to wait for each connection and reply, such as 10s or 1m30s")
	flags.StringVar(&o.serverName, "sni", "", "TLS: the host `NAME` to ask the service for (also the XMPP domain), if it is not the host given")
	flags.BoolVar(&o.followRedirects, "follow-redirects", false, "TLS: also scan a service in the same domain that HTTPS redirects to (up to 3)")
	flags.StringVar(&o.redirectCheck, "redirect-check", "auto", "TLS: whether to make the web request that finds redirects (auto, on or off); auto makes it on common web ports")
	flags.StringVar(&o.quicCheck, "quic-check", "on", "TLS: whether to scan HTTP/3 (QUIC) too, where the server advertises it (on or off)")
	flags.StringVar(&o.openVPNKeyFile, "openvpn-key", "", "OpenVPN: the server's tls-auth or tls-crypt key `FILE`, or a client's tls-crypt-v2 key")
	return command
}

// run checks the options and scans.
func (o *scanOptions) run(command *cobra.Command, args []string) error {
	// Zero would quietly mean the default, and less than zero would make
	// every connection time out at once.
	if o.timeout <= 0 {
		return fmt.Errorf("--timeout needs a length of time above zero, such as 10s or 1m30s, not %v", o.timeout)
	}
	if !slices.Contains(scanner.AllProtocols(), o.protocol) {
		return fmt.Errorf("the protocol %q is unknown. Use one of %s", o.protocol, strings.Join(scanner.AllProtocols(), ", "))
	}
	switch o.redirectCheck {
	case scanner.RedirectAuto, scanner.RedirectOn, scanner.RedirectOff:
	default:
		return fmt.Errorf("--redirect-check must be auto, on or off, not %q", o.redirectCheck)
	}
	switch o.quicCheck {
	case scanner.QUICCheckOn, scanner.QUICCheckOff:
	default:
		return fmt.Errorf("--quic-check must be on or off, not %q", o.quicCheck)
	}
	if command.Flags().Changed("parallel") && o.targetsFile == "" {
		return errors.New("--parallel works only with --targets, which scans a list of services")
	}
	if err := o.printOptions.checkScan("a scan"); err != nil {
		return err
	}
	securityPolicy, err := o.loadPolicy()
	if err != nil {
		return err
	}
	options, err := sharedScanOptions(o)
	if err != nil {
		return err
	}
	targets, parallel, err := chooseTargets(o, args)
	if err != nil {
		return err
	}
	// Last of the checks: finding that the results file can be written
	// makes it, which a refused command line should not.
	dest, err := o.destination(o.wanted(), command.Flags().Changed("save"))
	if err != nil {
		return err
	}
	return runScans(o, targets, parallel, options, securityPolicy, dest, machineid.ThisMachine(o.machine))
}

// sharedScanOptions are the settings every server is scanned with (a line of
// --targets may change some of them).
func sharedScanOptions(o *scanOptions) (scanner.Options, error) {
	var openVPNKey *openvpn.Key
	if o.openVPNKeyFile != "" {
		key, err := openvpn.LoadKey(o.openVPNKeyFile)
		if err != nil {
			return scanner.Options{}, fmt.Errorf("--openvpn-key: %w", err)
		}
		openVPNKey = key
	}
	options := scanner.Options{
		Protocol:   o.protocol,
		ServerName: o.serverName,
		Timeout:    o.timeout,

		FollowRedirects: o.followRedirects,
		RedirectCheck:   o.redirectCheck,
		QUICCheck:       o.quicCheck,
	}
	if openVPNKey != nil { // a nil pointer would look like a key
		options.OpenVPNKey = openVPNKey
	}
	return options, nil
}

// chooseTargets gives the servers to scan, a list from a file or the one on
// the command line, and how many to scan at once.
func chooseTargets(o *scanOptions, args []string) ([]target, int, error) {
	if o.targetsFile == "" {
		host, port, err := hostAndPort(args)
		if err != nil {
			return nil, 0, err
		}
		return []target{{Host: host, Port: port}}, 1, nil
	}
	if len(args) > 0 {
		return nil, 0, errors.New("--targets cannot be used with a host and port. Give one or the other")
	}
	if o.parallel < 1 {
		return nil, 0, errors.New("--parallel must be at least 1")
	}
	targets, err := readTargets(o.targetsFile)
	if err != nil {
		return nil, 0, err
	}
	return targets, o.parallel, nil
}

// runScans scans one server, or every server in a list. Each result is
// saved as soon as it is ready. The reader gets a summary (the summary lines
// for one server, a line each for a list), or, if asked for (see
// printOptions.wanted), the full reports.
func runScans(o *scanOptions, targets []target, parallel int, options scanner.Options, securityPolicy *policy.Policy, dest destination, origin results.Origin) error {
	format := o.format
	messages := dest.messages()

	if o.targetsFile != "" {
		fmt.Fprintf(stderr, "Scanning %s, up to %d at a time...\n", wording.Count(len(targets), "target"), parallel)
	}

	// As HTML or Markdown, several targets make one page (or
	// document): the reports are kept in parts, in the list's order, and
	// written when every scan has finished.
	combine := o.wanted() && len(targets) > 1 && (format == formatHTML || format == formatMarkdown)
	parts := make([]output.Part, len(targets))

	failures := 0

	// Every record says how many targets there were (results.Record.RunTargets).
	count := len(targets)

	// A list as JSON is JSON Lines, a line for every target, those that
	// failed too, whatever the length of the list.
	asLines := format == formatJSON && o.targetsFile != ""
	print := func(record results.Record, name string) {
		w := newReportWriter(format, name)
		if err := errors.Join(writeRecord(w, record, format, o.compact || asLines), w.Close()); err != nil {
			complain("error", asTyped(err))
			failures++
		}
	}

	// Run the scans. Each report is saved (and printed, if asked for) as
	// soon as it is ready; a target that fails does not stop the others.
	printed, finished := 0, 0
	lastName := ""
	scanTargets(targets, options, securityPolicy, parallel, func(place int, t target, report *netreport.Service, scanErr error) {
		finished++
		targetSite := o.site
		if t.Site != "" {
			targetSite = t.Site
		}
		if scanErr != nil {
			failures++
			if o.targetsFile == "" { // a list has a line for each
				spaceAboveMessage()
			}
			complain("error", "could not scan "+targetName(t)+". "+startSentence(asTyped(scanErr)))
			parts[place] = output.Part{Name: targetName(t), Failure: scanErr.Error()}
			record := results.NewErrorRecord(t.Host, t.Port, scanErr, origin, targetSite)
			record.RunTargets = &count
			if err := dest.save(record); err != nil {
				failures++
			}
			if o.wanted() && format == formatJSON {
				print(record, targetName(t))
			}
			return
		}
		printed++
		lastName = results.HostAndPort(report.Target)
		record := results.NewServiceRecord(report, origin, targetSite)
		record.RunTargets = &count
		if err := dest.save(record); err != nil {
			failures++
		}
		if !o.wanted() {
			if len(targets) == 1 {
				dest.spaceAbove()
			}
			for _, service := range servicesIn(report) {
				brief := output.BriefServer(subjects, service.report)
				if len(targets) == 1 {
					writeBrief(messages, service.name, brief)
				} else {
					fmt.Fprintln(messages, briefLine(service.name, brief))
				}
			}
			return
		}
		if combine {
			parts[place] = output.Part{Server: report}
			fmt.Fprintf(stderr, "Scanned %s (%d of %d).\n", targetName(t), finished, len(targets))
			return
		}
		if printed > 1 && format != formatJSON && format != formatCBOM {
			fmt.Println() // a blank line between text reports
		}
		print(record, report.Target.Host+" "+report.Target.Port.String())
	})

	if combine {
		if err := printCombined(parts, format, "servers"); err != nil {
			complain("error", asTyped(err))
			failures++
		}
	}

	if len(targets) > 1 {
		fmt.Fprintf(stderr, "Finished: %d scanned, %d failed.\n", printed, len(targets)-printed)
	}
	// Where the results are, and how to read them in full.
	one := ""
	if len(targets) == 1 {
		one = lastName
	}
	if o.wanted() {
		messages = stderr // stdout holds the report
	}
	if printed == 0 {
		dest.afterFailures(messages, len(targets))
	} else {
		dest.afterScan(messages, len(targets), one, o.site, o.wanted())
	}
	if failures > 0 {
		return errReported
	}
	return nil
}

// namedService is a service that has answers of its own in the summary of a scan.
type namedService struct {
	name   string
	report *netreport.Service
}

// servicesIn lists the services that one scan covered: the target, the servers its
// redirects led to (--follow-redirects), and the HTTP/3 service of each. A redirect leads
// to a server that nobody typed, and its name says where it came from.
func servicesIn(report *netreport.Service) []namedService {
	nameOf := func(service *netreport.Service) string {
		return service.Target.Host + " port " + service.Target.Port.String()
	}
	var services []namedService
	from := ""
	for server := report; server != nil; server = server.RedirectScan {
		services = append(services, namedService{nameOf(server) + from, server})
		if server.QUICScan != nil {
			services = append(services, namedService{nameOf(server.QUICScan) + from, server.QUICScan})
		}
		from = " (redirected from " + nameOf(server) + ")"
	}
	return services
}
