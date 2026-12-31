package main

// "hordwise listen": report on the clients that connect.

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/judge"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/render/output"
	"github.com/hordwise/hordwise/internal/scan/listener"
	"github.com/hordwise/hordwise/internal/scan/machineid"
	"github.com/hordwise/hordwise/internal/scan/protocols/openvpn"
	"github.com/hordwise/hordwise/internal/util/crash"
)

// listenOptions are the options of listening.
type listenOptions struct {
	printOptions
	saveOptions

	protocol string
	timeout  time.Duration
	count    int

	openVPNKeyFile string
}

// listenCommand makes "hordwise listen".
func listenCommand() *cobra.Command {
	o := &listenOptions{}
	command := &cobra.Command{
		Use:   "listen [ADDRESS]:PORT",
		Short: "Wait for clients to connect, and report what they offer",
		Long: "Wait for clients to connect to this machine, and report the cryptography each\n" +
			"one offers. Clients can use TLS, SSH, STARTTLS, VNC, OpenVPN, DTLS or IKE.",
		Example: "  hordwise listen :8443\n" +
			"  hordwise listen :2525 --protocol smtp --count 0",
		Args: exactArguments(1, "give the one address to listen on, such as :8443"),
	}
	command.RunE = func(command *cobra.Command, args []string) error { return o.run(command, args[0]) }

	flags := newFlags(command)
	o.printOptions.addTo(flags, fullHelp, formatHelp)
	o.saveOptions.addTo(flags, "a `NAME` for the network the clients are in, saved with each result. It keeps networks that use the same private addresses apart",
		"the `NAME` to save for the listening machine, in place of its host name")
	flags.IntVar(&o.count, "count", 1, "how many clients to report on before stopping, or 0 to continue until you press Ctrl-C")
	flags.StringVar(&o.protocol, "protocol", listener.ProtocolAuto, "what the clients speak: "+strings.Join(listener.AllProtocols(), ", "))
	flags.StringVar(&o.openVPNKeyFile, "openvpn-key", "", "OpenVPN: the clients' tls-auth or tls-crypt key `FILE`, or their server's tls-crypt-v2 key")
	flags.DurationVar(&o.timeout, "timeout", 5*time.Second, "how long to wait for each client's messages, such as 10s or 1m30s")
	return command
}

// run checks the options and listens.
func (o *listenOptions) run(command *cobra.Command, address string) error {
	// Check all this before taking the port, so a mistake is reported
	// straight away.
	if o.timeout <= 0 {
		return fmt.Errorf("--timeout needs a length of time above zero, such as 10s or 1m30s, not %v", o.timeout)
	}
	address, err := listeningAddress(address)
	if err != nil {
		return err
	}
	if !slices.Contains(listener.AllProtocols(), o.protocol) {
		return fmt.Errorf("listening mode does not support the protocol %q. Use one of %s", o.protocol, strings.Join(listener.AllProtocols(), ", "))
	}
	if o.count < 0 {
		return errors.New("--count cannot be negative")
	}
	options := listener.Options{Protocol: o.protocol, Count: o.count, Timeout: o.timeout}
	if o.openVPNKeyFile != "" {
		key, err := openvpn.LoadKey(o.openVPNKeyFile)
		if err != nil {
			return fmt.Errorf("--openvpn-key: %w", err)
		}
		options.Key = key
	}
	if err := o.printOptions.checkScan("listening"); err != nil {
		return err
	}
	securityPolicy, err := o.loadPolicy()
	if err != nil {
		return err
	}
	dest, err := o.destination(o.wanted(), command.Flags().Changed("save"))
	if err != nil {
		return err
	}
	origin := machineid.ThisMachine(o.machine)
	if err := listen(address, options, securityPolicy, o.format, o.compact, o.wanted(), dest, origin, o.site); err != nil {
		return failure{err}
	}
	return nil
}

// clientHandler is given the report on each client, as soon as it is ready.
type clientHandler = func(*netreport.Client) error

// listen runs listening mode: it waits for clients on address and prints
// a summary (or, if asked for, the full report: wantReport) on each one as
// soon as it is ready, in the chosen format, and saves each to dest. With
// --format json several clients are JSON Lines, a line for each; with cbom each
// client gets its own document. With html or markdown and
// more than one client (--count other than 1), the reports are kept and
// printed together as one page or document when the last client is done,
// or when Ctrl-C is pressed. The protocol and count have already been
// checked by the command.
func listen(address string, options listener.Options, securityPolicy *policy.Policy, format string, compact, wantReport bool, dest destination, origin results.Origin, site string) error {
	combine := wantReport && options.Count != 1 && (format == formatHTML || format == formatMarkdown)
	var parts []output.Part

	// Several clients as JSON are JSON Lines.
	asLines := format == formatJSON && options.Count != 1

	// Each report is printed as soon as it is ready (or kept, to combine).
	printed := 0
	lastClient := ""
	printReport := func(report *netreport.Client) error {
		printed++
		lastClient = report.Client.IPAddress
		judgeClient(securityPolicy, report)
		record := results.NewClientRecord(report, origin, site)
		if err := dest.save(record); err != nil {
			return err
		}
		name := report.Client.IPAddress + " port " + report.Client.Port.String()
		brief := output.BriefClient(subjects, report)
		if !wantReport {
			// As for servers: the summary in full when one client was
			// asked for, and a line each in a list of several.
			if options.Count == 1 {
				dest.spaceAbove()
				writeBrief(dest.messages(), name, brief)
			} else {
				fmt.Fprintln(dest.messages(), briefLine(name, brief))
			}
			return nil
		}
		if combine {
			parts = append(parts, output.Part{Client: report})
			fmt.Fprintf(stderr, "Client %d: %s, %s\n", printed, name, brief.Service())
			return nil
		}
		if printed > 1 && format != formatJSON && format != formatCBOM {
			fmt.Println() // a blank line between text reports
		}
		w := newReportWriter(format, "client "+report.Client.IPAddress)
		return errors.Join(writeRecord(w, record, format, compact || asLines), w.Close())
	}

	socket, serve, err := openSocket(address, options)
	if err != nil {
		return err
	}
	defer socket.Close()

	// Say where the results are once listening ends.
	notes := dest.messages()
	if wantReport {
		notes = stderr
	}
	// Where the results are, and how to read them in full.
	after := func() {
		one := ""
		if printed == 1 {
			one = lastClient
		}
		dest.afterScan(notes, printed, one, site, wantReport)
	}
	defer after()

	// Ctrl-C stops the wait without ending the program, so that the page can
	// still be written, and the reader told where the results are. Closing the
	// socket makes serve return (with an error, which is then expected). A
	// second Ctrl-C ends the program at once, as usual.
	var stopped atomic.Bool
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	defer signal.Stop(interrupt)
	go func() {
		<-interrupt
		signal.Stop(interrupt)
		stopped.Store(true)
		socket.Close()
	}()
	err = serve(printReport)
	if stopped.Load() {
		err = nil
		fmt.Fprintln(stderr, "Stopped.")
		if printed == 0 {
			fmt.Fprintln(stderr, "No client connected, which means that there is nothing to report.")
		}
	}
	if len(parts) == 0 { // none are kept unless they are to be combined
		return err
	}
	if printErr := printCombined(parts, format, "clients"); printErr != nil && err == nil {
		err = printErr
	}
	return err
}

// judgeClient judges what one client offered. What it offered came from
// outside, so a fault here must not end the listening: it becomes a problem
// in that client's report.
func judgeClient(securityPolicy *policy.Policy, report *netreport.Client) {
	if fault := crash.Catch(func() { judge.Client(securityPolicy, report) }); fault != nil {
		report.Problems = append(report.Problems, fault.Error())
		report.Trust = securityPolicy.Trust()
		report.Verdicts = &judgement.Verdicts{Policy: securityPolicy.Info()}
	}
}
