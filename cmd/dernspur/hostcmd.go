package main

// "dernspur host": a scan of the machine dernspur runs on (see package
// hostscan).
//
//	dernspur host                          save to dernspur.jsonl, print a summary
//	dernspur host --format text            also print the full report (or markdown,
//	                                         html, json, cbom)
//	dernspur host --save results.jsonl     save to another results file
//	dernspur host --no-save                save nothing
//	dernspur host --skip-path /srv/share   leave a folder out of the search
//	dernspur host --include-caches         search caches too
//	dernspur host --probe-services         also connect to listening services
//	dernspur host --debug-privilege        on Windows, look into more processes

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/results"
	"github.com/dernspur/dernspur/internal/judge"
	"github.com/dernspur/dernspur/internal/render/output"
	"github.com/dernspur/dernspur/internal/scan/host/hostscan"
	"github.com/dernspur/dernspur/internal/scan/machineid"
)

// hostMemoryTarget is the memory Go is asked to stay under during a host
// scan, so that it frees finished data sooner. It is not a cap: a scan that
// needs more gets it. A scan of a desktop with two browsers peaked at about
// 480 MB without it and 285 MB with it, in the same time.
const hostMemoryTarget = 256 << 20

// setMemoryTarget sets hostMemoryTarget, unless the user has chosen their
// own with GOMEMLIMIT, which Go has then applied already.
func setMemoryTarget() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(hostMemoryTarget)
	}
}

// hostOptions are the options of "dernspur host".
type hostOptions struct {
	printOptions
	saveOptions

	searchPath, skipPath         string
	includeCaches, probeServices bool
	debugPrivilege               bool
}

// hostCommand makes "dernspur host".
func hostCommand() *cobra.Command {
	o := &hostOptions{}
	command := &cobra.Command{
		Use:   "host",
		Short: "Scan this machine",
		Long: "Scan this machine, and report on its cryptography: TLS, SSH and VPN software and\n" +
			"their settings, Java, certificates and keys, and disk encryption.\n\n" +
			"Dernspur also searches the local disks for software that did not come from a\n" +
			"package. This can take several minutes. To leave out large data folders, use\n" +
			"--skip-path.",
		Example: "  dernspur host\n" +
			"  dernspur host --format html > web01.html\n" +
			"  dernspur host --search-path /opt,/srv",
		Args: noArguments("host scans this machine, and takes no host or port. To scan a service, leave out the word host: dernspur example.com 443"),
	}
	command.RunE = func(command *cobra.Command, _ []string) error { return o.run(command) }

	flags := newFlags(command)
	o.printOptions.addTo(flags, fullHelp, formatHelp)
	o.saveOptions.addTo(flags, "a `NAME` for the network this machine is in, saved with the result. It keeps networks that use the same private addresses apart",
		"the `NAME` to save for this machine, in place of its host name (for cloned virtual machines)")
	flags.StringVar(&o.searchPath, "search-path", "", "search only these `FOLDERS` (separated by commas), not all the local disks. The system's own software and settings are always read")
	flags.StringVar(&o.skipPath, "skip-path", "", "leave these `FOLDERS` (separated by commas) out of the search")
	flags.BoolVar(&o.includeCaches, "include-caches", false, "also search caches, such as .cache and temporary folders")
	flags.BoolVar(&o.probeServices, "probe-services", false, "also connect to the services listening on this machine, to see what they accept (this shows in their logs)")
	flags.BoolVar(&o.debugPrivilege, "debug-privilege", false, "Windows: switch the debug privilege on, to see the programs of the system and of other users (security software may notice)")
	return command
}

// run checks the options and scans this machine.
func (o *hostOptions) run(command *cobra.Command) error {
	setMemoryTarget()
	if o.debugPrivilege && runtime.GOOS != "windows" {
		return errors.New("--debug-privilege is for Windows only")
	}
	searchPaths := pathList(o.searchPath)
	// Named but empty, as an unset variable in a script leaves it, is not a
	// request to search the whole machine.
	if command.Flags().Changed("search-path") && len(searchPaths) == 0 {
		return errors.New("--search-path needs a folder")
	}
	// A mistyped folder would be a search of nothing, and an answer that looks
	// like one about the machine's software.
	for _, folder := range searchPaths {
		info, err := os.Stat(folder)
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("--search-path names %s, which does not exist", folder)
		}
		if err == nil && !info.IsDir() {
			return fmt.Errorf("--search-path names %s, which is not a folder", folder)
		}
	}
	skipPaths := pathList(o.skipPath)
	if err := o.printOptions.check("dernspur host", scanFormats); err != nil {
		return err
	}
	securityPolicy, err := o.loadPolicy()
	if err != nil {
		return err
	}
	// Find a results file that cannot be written now, not after the
	// minutes a disk search can take.
	dest, err := o.destination(o.wanted(), command.Flags().Changed("save"))
	if err != nil {
		return err
	}

	// The same machine identity as the results file uses, so the report
	// and the saved record agree.
	origin := machineid.ThisMachine(o.machine)
	options := hostscan.Options{
		MachineName:     o.machine,
		MachineID:       origin.ID,
		MachineIDSource: origin.IDSource,
		SearchPaths:     searchPaths,
		SkipPaths:       skipPaths,
		IncludeCaches:   o.includeCaches,
		ProbeServices:   o.probeServices,
		DebugPrivilege:  o.debugPrivilege,
	}
	report := scanShowingProgress(options)
	judge.Host(subjects, securityPolicy, report)
	record := results.NewMachineRecord(report, origin, o.site)

	var failed error
	notes := dest.messages()
	if o.wanted() {
		w := newReportWriter(o.format, report.Machine.HostName)
		if err := errors.Join(writeRecord(w, record, o.format, o.compact), w.Close()); err != nil {
			fmt.Fprintln(stderr, "error:", asTyped(err))
			failed = errReported
		}
		notes = stderr // standard output holds the report
	} else {
		writeBrief(notes, report.Machine.HostName+" (this machine)", output.BriefHost(subjects, report))
	}
	// A summary says that it may be incomplete; a full report does under Problems.
	if report.Machine.Administrator.IsNo() && !o.wanted() {
		fmt.Fprintln(notes, "\n"+machinereport.NotAdministrator(runtime.GOOS))
	}
	if err := dest.save(record); err != nil {
		failed = errReported
	}
	dest.afterScan(notes, 1, report.Machine.HostName, o.site, o.wanted())
	return failed
}

// scanShowingProgress scans the machine, showing how far it has got if a
// person is watching (progress.go).
func scanShowingProgress(options hostscan.Options) *machinereport.Report {
	if watched() {
		progress := startProgress(time.Second)
		defer progress.finish()
		options.Progress = progress
	}
	return hostscan.Scan(options)
}

// pathList splits a comma-separated list of folders. A relative path means
// one under the current folder, so each is made absolute.
func pathList(list string) []string {
	paths := []string{}
	for _, path := range strings.Split(list, ",") {
		if path = strings.TrimSpace(path); path == "" {
			continue
		}
		if absolute, err := filepath.Abs(path); err == nil {
			path = absolute
		}
		paths = append(paths, path)
	}
	return paths
}
