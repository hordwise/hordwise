package main

// "dernspur report": what a results file holds, without scanning again.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"

	"github.com/spf13/cobra"

	"github.com/dernspur/dernspur/internal/data/results"
	"github.com/dernspur/dernspur/internal/judge/estate"
	"github.com/dernspur/dernspur/internal/judge/policy"
	"github.com/dernspur/dernspur/internal/render/cbom"
	"github.com/dernspur/dernspur/internal/render/jsonreport"
	"github.com/dernspur/dernspur/internal/render/output"
	"github.com/dernspur/dernspur/internal/util/textfile"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// reportOptions are the options of "dernspur report".
type reportOptions struct {
	printOptions
	name, site string
}

// reportCommand makes "dernspur report".
func reportCommand() *cobra.Command {
	o := &reportOptions{}
	command := &cobra.Command{
		Use:   "report [FILE]",
		Short: "Report on saved results",
		Long: "Report on results that you saved earlier, without scanning again. Dernspur uses\n" +
			"the newest result for each service, client and machine.\n\n" +
			"The report is an overview of how ready they are for post-quantum cryptography. For the\n" +
			"full report of one of them, use --name. If you do not name a FILE, Dernspur\n" +
			"reads dernspur.jsonl.",
		Example: "  dernspur report\n" +
			"  dernspur report --name web01\n" +
			"  dernspur report --full --format html > everything.html\n" +
			"  dernspur report monday.jsonl --format cbom > monday.cbom.json",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return errors.New("\"dernspur report\" reads one results file. To report on several, join them into one first")
			}
			return nil
		},
	}
	command.RunE = func(command *cobra.Command, args []string) error { return o.run(command, args) }

	flags := newFlags(command)
	o.printOptions.addTo(flags, "print the overview, and then every full report",
		"the report's `FORMAT`: text, json, markdown, html, cbom (one CBOM of everything) or csv (overview only)")
	flags.StringVar(&o.name, "name", "", "print the full report of the service, client or machine with this `NAME`: a host name, an address, host:port or a machine's name")
	flags.StringVar(&o.site, "site", "", "report only on the results saved with this site `NAME`")
	return command
}

// run checks the options and reports.
func (o *reportOptions) run(command *cobra.Command, args []string) error {
	if err := o.printOptions.check("report", readinessFormats); err != nil {
		return err
	}
	if command.Flags().Changed("name") {
		if o.name == "" {
			return errors.New("--name needs the name of a service, client or machine")
		}
		if o.format == formatCSV {
			return errors.New("--name gives one full report, which cannot be written as CSV. Choose another format")
		}
	}
	securityPolicy, err := o.loadPolicy()
	if err != nil {
		return err
	}
	path := defaultSaveFile
	if len(args) == 1 {
		path = args[0]
	} else if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return failure{fmt.Errorf("there is no %s in this folder, which is where Dernspur saves its results. Scan something first, or give the name of a results file", path)}
	}
	if err := printFromResults(path, o.site, o.name, o.full, o.format, o.compact, securityPolicy); err != nil {
		return failure{err}
	}
	return nil
}

// printFromResults reports on the newest results in a results file: the
// post-quantum readiness report (format text, html, csv, markdown or json), or one
// environment-wide CBOM (format cbom). site, if given, keeps only the
// results of that site. one, if given, is the name of a single server,
// client or machine to give in full instead (see printNamedResults). full
// adds every full report after the readiness report. A file
// with a single result is given in full without being asked (see
// onlyResult).
func printFromResults(path, site, one string, full bool, format string, compact bool, securityPolicy *policy.Policy) error {
	records, warnings, err := results.Read(path)
	for _, warning := range warnings {
		complain("warning", warning)
	}
	if notResults := (*results.NotResultsError)(nil); errors.As(err, &notResults) {
		return err
	}
	if err != nil {
		return textfile.Unreadable(path, err)
	}
	file, read := path, len(records)
	if site != "" {
		records = results.BySite(records, site)
		path += " (site " + site + ")"
	}
	servers, clients, hosts, failed := results.Latest(records)
	if len(servers) == 0 && len(clients) == 0 && len(hosts) == 0 && len(failed) == 0 {
		return noResults(file, site, read, len(warnings))
	}
	used := len(servers) + len(clients) + len(hosts)
	if one != "" || len(records) == 1 {
		used = 0 // nothing was chosen between, or --name chooses
	}
	fmt.Fprintln(stderr, whatFileHolds(path, len(records), used, servers, clients, hosts, failed))
	if one != "" {
		w := newReportWriter(format, one)
		return errors.Join(printNamedResults(w, servers, clients, hosts, one, format, compact, securityPolicy), w.Close())
	}
	if record, only := onlyResult(servers, clients, hosts, failed, format); only {
		fmt.Fprintln(stderr, "This is a full report, as there is only one result to show.")
		judgeRecords(servers, clients, hosts, securityPolicy)
		w := newReportWriter(format, recordName(record))
		return errors.Join(writeRecord(w, record, format, compact), w.Close())
	}
	w := newReportWriter(format, "readiness")
	return errors.Join(writeFromResults(w, servers, clients, hosts, failed, path, full, format, compact, securityPolicy), w.Close())
}

// whatFileHolds says how many results a file has, which of them the report uses
// (nothing, if used, their number, is 0), and how many services could not be scanned.
func whatFileHolds(path string, all, used int, servers, clients, hosts []results.Record, failed []string) string {
	said := path + " has " + wording.Count(all, "result") + "."
	if used > 0 {
		each := " for each of "
		if used == 1 {
			each = ", for "
		}
		said += " This report uses the newest" + each + countKinds(servers, clients, hosts) + "."
	}
	if len(failed) > 0 {
		said += " The latest scan of " + wording.Count(len(failed), "service") + " failed."
	}
	return said
}

// countKinds counts the results of each kind: "2 services, 1 client and 1 machine". A
// kind with none is left out.
func countKinds(servers, clients, hosts []results.Record) string {
	var kinds []string
	for _, kind := range []struct {
		records []results.Record
		noun    string
	}{{servers, "service"}, {clients, "client"}, {hosts, "machine"}} {
		if len(kind.records) > 0 {
			kinds = append(kinds, wording.Count(len(kind.records), kind.noun))
		}
	}
	return wording.List(kinds)
}

// noResults is the error for a file with nothing to report on. site is the one asked
// for, "" for any; read is how many results of any site there were; and warned how
// many warnings about lines that were left out have been printed.
func noResults(path, site string, read, warned int) error {
	switch {
	case site != "" && read > 0:
		return fmt.Errorf("%s has no results for the site %q", path, site)
	case warned == 1:
		return fmt.Errorf("%s has no results that this version of Dernspur can read (see the warning above)", path)
	case warned > 1:
		return fmt.Errorf("%s has no results that this version of Dernspur can read (see the warnings above)", path)
	}
	return fmt.Errorf("%s has no results in it", path)
}

// onlyResult gives the one result of a file that holds nothing else, when its
// full report is what a reader would want: a readiness table of one has
// nothing to compare. A failed scan beside it keeps the table, which says
// so. Scripts read json, csv and cbom, so those keep one shape whatever the
// file holds.
func onlyResult(servers, clients, hosts []results.Record, failed []string, format string) (results.Record, bool) {
	all := slices.Concat(servers, clients, hosts)
	read := format == formatText || format == formatHTML || format == formatMarkdown
	if !read || len(all) != 1 || len(failed) > 0 {
		return results.Record{}, false
	}
	return all[0], true
}

// recordName names a record's report, for the file it may be saved to, as a
// scan names it.
func recordName(record results.Record) string {
	switch record.Kind {
	case results.KindService:
		return record.Service.Target.Host + " " + record.Service.Target.Port.String()
	case results.KindClient:
		return "client " + record.Client.Client.IPAddress
	}
	return record.Machine.Machine.HostName
}

// printNamedResults writes the full report of each server, client or machine
// called name, from the newest records, in the format a scan of it would use
// (text, json, markdown, html or cbom). Each record is judged first, like
// every record read, so a report is the one a scan with this policy would
// have printed.
//
// Several matches are printed one after another (json: JSON Lines).
// Markdown and HTML make them one page with an overview, and cbom one CBOM of
// them all, as two pages or CBOMs end to end would not be a valid file.
func printNamedResults(w io.Writer, servers, clients, hosts []results.Record, name, format string, compact bool, securityPolicy *policy.Policy) error {
	matches, err := results.FindAll(servers, clients, hosts, name)
	if err != nil {
		return err
	}
	servers, clients, hosts = nil, nil, nil
	for _, record := range matches {
		switch record.Kind {
		case results.KindService:
			servers = append(servers, record)
		case results.KindClient:
			clients = append(clients, record)
		default:
			hosts = append(hosts, record)
		}
	}
	// Judge just these records, with the same function as the whole file.
	judgeRecords(servers, clients, hosts, securityPolicy)

	if len(matches) > 1 {
		switch format {
		case formatCBOM:
			return writeJSON(w, cbom.BuildEnvironment(subjects, servers, clients, hosts, nil, name), compact)
		case formatHTML, formatMarkdown:
			if len(hosts) > 0 {
				return fmt.Errorf("%q names %d results, one of them a machine, whose report cannot share a page with others. Use --format text, or choose one result with --site or a fuller name", name, len(matches))
			}
			var parts []output.Part
			for _, record := range matches {
				parts = append(parts, output.Part{Server: record.Service, Client: record.Client})
			}
			if format == formatHTML {
				return output.WriteCombinedHTML(subjects, w, parts)
			}
			return output.WriteCombinedMarkdown(subjects, w, parts)
		}
	}
	for i, record := range matches {
		if i > 0 && format != formatJSON {
			fmt.Fprintln(w) // a blank line between text reports
		}
		if err := writeRecord(w, record, format, compact || len(matches) > 1); err != nil {
			return err
		}
	}
	return nil
}

// writeFromResults writes what printFromResults prints, from the newest
// records (as results.Latest picks them) to w. source names where they came
// from, for the report. full adds every full report; a CBOM holds them all
// without it.
func writeFromResults(w io.Writer, servers, clients, hosts []results.Record, failed []string, source string, full bool, format string, compact bool, securityPolicy *policy.Policy) error {
	judgeRecords(servers, clients, hosts, securityPolicy)
	if format == formatCBOM {
		return writeJSON(w, cbom.BuildEnvironment(subjects, servers, clients, hosts, failed, source), compact)
	}
	report := estate.Build(subjects, servers, clients, hosts, failed, source)
	if full {
		return writeFullFromResults(w, report, format)
	}
	switch format {
	case formatHTML:
		return output.WriteReadinessHTML(w, report)
	case formatCSV:
		return output.WriteReadinessCSV(w, report)
	case formatMarkdown:
		return output.WriteReadinessMarkdown(subjects, w, report)
	case formatJSON:
		return jsonreport.Write(w, jsonreport.Overview(report), compact)
	}
	return output.WriteReadinessText(subjects, w, report)
}

// writeFullFromResults writes the readiness report and then every report in
// it (formats text, markdown, html and json).
func writeFullFromResults(w io.Writer, report *estate.Report, format string) error {
	switch format {
	case formatHTML:
		return output.WriteReadinessFullHTML(subjects, w, report)
	case formatMarkdown:
		return output.WriteReadinessFullMarkdown(subjects, w, report)
	case formatJSON:
		// JSON Lines: the overview, then a line for each report.
		if err := jsonreport.Write(w, jsonreport.Overview(report), true); err != nil {
			return err
		}
		for _, item := range report.Reports() {
			if err := writeRecord(w, *item.Record, format, true); err != nil {
				return err
			}
		}
		return nil
	}
	return output.WriteReadinessFullText(subjects, w, report)
}
