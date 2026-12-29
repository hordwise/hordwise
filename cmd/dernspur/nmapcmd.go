package main

// This file runs "dernspur nmap-to-list": it turns nmap's XML output into
// a plain list of targets, ready for scan --targets. Nothing is scanned.
//
//	nmap -p 22,443,993 -oX scan.xml 10.0.0.0/24
//	dernspur nmap-to-list scan.xml > targets.txt
//	(read targets.txt, edit it)
//	dernspur scan --targets targets.txt --save results.jsonl
//
// or, with no file in between, "-" reads standard input:
//
//	nmap -p 22,443,993 -oX - 10.0.0.0/24 | dernspur nmap-to-list - > targets.txt
//
// Why a separate step: every port nmap reports open would otherwise be
// probed, including printers (which may print what is sent) and industrial
// or medical equipment. With the list in between, a person sees exactly
// what will be scanned, and can keep it as a record of the scope.
//
// Ports and services that can misbehave when probed (risky.go) are written
// as comments, marked "LEFT OUT", and the command says so on standard error.
// To scan one, delete the "# " at the start of its line.

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dernspur/dernspur/internal/scan/scanner"
	"github.com/dernspur/dernspur/internal/util/textfile"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// nmapToListCommand makes "dernspur nmap-to-list".
func nmapToListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "nmap-to-list FILE",
		Short: "Turn nmap's output into a list of targets (scans nothing)",
		Long: "Turn nmap's XML output (nmap -oX) into a list of targets, which you can read and\n" +
			"edit before you scan it with dernspur scan --targets. This command scans\n" +
			"nothing itself.\n\n" +
			"Printers and industrial or medical equipment can react badly to a scan.\n" +
			"Dernspur marks their ports LEFT OUT, and a scan of the list skips them. To scan\n" +
			"one, delete the \"# \" at the start of its line.",
		Example: "  dernspur nmap-to-list scan.xml > targets.txt\n" +
			"  nmap -p 22,443 -oX - 10.0.0.0/24 | dernspur nmap-to-list - > targets.txt",
		Args: exactArguments(1, "give the nmap XML file to convert, or - for standard input"),
		RunE: func(_ *cobra.Command, args []string) error { return nmapToList(args[0]) },
	}
}

// nmapToList prints the list of targets made from nmap's output at path ("-"
// for standard input).
func nmapToList(path string) error {
	var input io.Reader = os.Stdin
	name := "standard input"
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return failure{textfile.Unreadable(path, err)}
		}
		defer file.Close()
		input, name = file, path
	}

	entries, err := parseNmapXML(input, name)
	if err != nil {
		return failure{err}
	}
	list := convertNmap(entries, name, time.Now())
	if _, err := io.WriteString(os.Stdout, list.Text); err != nil {
		return failure{err}
	}
	fmt.Fprint(stderr, list.Summary(name))
	return nil
}

// nmapList is the result of converting nmap's output.
type nmapList struct {
	Text     string         // the list, to write to a file
	Written  int            // targets that will be scanned
	LeftOut  map[string]int // lines commented out, by kind of equipment
	Unusable int            // entries skipped: a host name or port that cannot be written in a list
}

// convertNmap writes the entries as a list of targets (see targets.go for
// its form). Ports and services that can misbehave when probed are written
// as comments. now is the date for the heading, so tests can fix it.
func convertNmap(entries []nmapEntry, source string, now time.Time) nmapList {
	list := nmapList{LeftOut: map[string]int{}}
	body := &strings.Builder{}
	for _, entry := range entries {
		if !usableName(entry.Host) || !usablePort(entry.Port) {
			list.Unusable++
			continue
		}
		line := listLine(entry)
		if kind, because := riskyReason(entry); kind != "" {
			list.LeftOut[kind]++
			fmt.Fprintf(body, "# %s   # LEFT OUT: %s\n", line, because)
			continue
		}
		list.Written++
		if entry.Service != "" {
			line += "   # nmap's name for it: " + plain(entry.Service)
		}
		fmt.Fprintln(body, line)
	}

	head := &strings.Builder{}
	fmt.Fprintf(head, "# Targets for Dernspur, made from nmap's output (%s) on %s.\n", plain(source), now.Format("2006-01-02"))
	fmt.Fprintln(head, "# Dernspur has not scanned them yet. Read and edit this list, and then run:")
	fmt.Fprintln(head, "#   dernspur scan --targets FILE")
	fmt.Fprintln(head, "# You can add settings after a port: protocol=, sni=, site=, openvpn-key=,")
	fmt.Fprintln(head, "# timeout=, redirect-check= and quic-check=.")
	if left := list.leftOutTotal(); left > 0 {
		ports := "Their ports"
		if left == 1 {
			ports = "Its port"
		}
		fmt.Fprintf(head, "#\n# %s %s marked LEFT OUT, and will not be scanned. %s may belong to\n", wording.Count(left, "line"), wording.Are(left), ports)
		fmt.Fprintln(head, "# printers or to industrial or medical equipment, which can react badly to a scan.")
		fmt.Fprintln(head, "# To scan one, delete the \"# \" at the start of its line.")
	}
	fmt.Fprintln(head)
	list.Text = head.String() + body.String()
	return list
}

// listLine writes an entry as a line of a targets list, without a comment.
func listLine(entry nmapEntry) string {
	line := entry.Host + " " + entry.Port
	if strings.Contains(entry.Host, ":") { // an IPv6 address
		line = "[" + entry.Host + "]:" + entry.Port
	}
	// UDP 443 is usually HTTP/3, which has a protocol of its own. If QUIC
	// does not answer, the scan tries DTLS on the port itself (see
	// scanner/dtlsinstead.go). (IKE and OpenVPN on UDP are recognised from
	// their ports.)
	if entry.Transport == "udp" && entry.Port == "443" {
		line += " protocol=" + scanner.ProtocolQUIC
	}
	return line
}

// leftOutTotal is how many lines were commented out.
func (list nmapList) leftOutTotal() int {
	total := 0
	for _, count := range list.LeftOut {
		total += count
	}
	return total
}

// Summary says what was done, for standard error: how many targets, and a
// warning, if any lines were left out, to review them.
func (list nmapList) Summary(source string) string {
	text := &strings.Builder{}
	fmt.Fprintf(text, "The list has %s from %s.", wording.Count(list.Written, "target"), source)
	switch list.Written {
	case 0:
	case 1:
		text.WriteString(" Dernspur has not scanned it yet.")
	default:
		text.WriteString(" Dernspur has not scanned them yet.")
	}
	text.WriteString("\n")
	if left := list.leftOutTotal(); left > 0 {
		kinds := []string{}
		for kind, count := range list.LeftOut {
			kinds = append(kinds, fmt.Sprintf("%s (%d)", kind, count))
		}
		sort.Strings(kinds)
		they := "they"
		if left == 1 {
			they = "it"
		}
		fmt.Fprintf(text, "%d more %s marked LEFT OUT, and will not be scanned, as %s may react badly to a scan: %s.\n", left, wording.Are(left), they, strings.Join(kinds, ", "))
		fmt.Fprintln(text, "To scan one, delete the \"# \" at the start of its line.")
	}
	switch {
	case list.Unusable == 1:
		fmt.Fprintln(text, "1 port was skipped, as its host name or number is not valid.")
	case list.Unusable > 1:
		fmt.Fprintf(text, "%d ports were skipped, as their host names or numbers are not valid.\n", list.Unusable)
	}
	return text.String()
}

// usableName is true for a host name or IP address that can be written in a
// list: letters, digits and . - _ : % (an IPv6 address has colons, and may
// have a zone such as %eth0). nmap's output is not trusted to be tidy, and a
// space, # or = in a name would change what the line means.
func usableName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		letter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !letter && !strings.ContainsRune(".-_:%", r) {
			return false
		}
	}
	return true
}

// usablePort is true for a number from 1 to 65535: nmap can find port 0 open,
// which cannot be connected to, and one such line would have the whole list
// refused.
func usablePort(port string) bool {
	number, err := strconv.ParseUint(port, 10, 16) // takes no sign
	return err == nil && number > 0
}
