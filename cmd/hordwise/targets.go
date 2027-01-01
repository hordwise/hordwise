package main

// This file handles --targets: scanning a list of servers from a file,
// several at a time (--parallel).
//
// The file has one target per line, "host port" or "host:port", optionally
// followed by settings (protocol=, site= and others) that override the
// command line's flags for that line only. "From a list" in docs/reference/service-scans.md
// describes the format, with examples.
//
// Each OpenVPN key file named is read once, before any scanning starts, so
// a wrong path is reported at once, with its line number.
//
// "--targets -" reads the list from standard input. The file cannot be
// nmap's XML output: turn that into a list first with "hordwise
// nmap-to-list", read it, and scan the list (see nmapcmd.go).

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/judge"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/scan/protocols/openvpn"
	"github.com/hordwise/hordwise/internal/scan/scanner"
	"github.com/hordwise/hordwise/internal/util/crash"
	"github.com/hordwise/hordwise/internal/util/textfile"
)

// target is one line of a targets file.
type target struct {
	Line       int // line number, for error messages
	Host       string
	Port       string
	Protocol   string // "" means: use the --protocol flag
	ServerName string // "" means: use the --sni flag
	Site       string // "" means: use the --site flag

	// Timeout is from timeout=; 0 means: use the --timeout flag.
	Timeout time.Duration
	// RedirectCheck is from redirect-check= (auto, on or off); "" means:
	// use the --redirect-check flag.
	RedirectCheck string
	// QUICCheck is from quic-check= (on or off); "" means: use the
	// --quic-check flag.
	QUICCheck string

	// OpenVPNKeyFile is the path from openvpn-key= and OpenVPNKey the key
	// read from it (loadTargetKeys). "" and nil mean: use the --openvpn-key flag.
	OpenVPNKeyFile string
	OpenVPNKey     *openvpn.Key
}

// readTargets reads a targets file, or standard input if path is "-".
func readTargets(path string) ([]target, error) {
	name := path
	var input io.Reader
	if path == "-" {
		name, input = "standard input", os.Stdin
	} else {
		file, err := os.Open(path)
		if err != nil {
			return nil, textfile.Unreadable(path, err)
		}
		defer file.Close()
		input = file
	}
	targets, err := readTargetsFrom(input, name)
	if err != nil {
		return nil, err
	}
	if err := loadTargetKeys(targets, name); err != nil {
		return nil, err
	}
	return targets, nil
}

// loadTargetKeys reads the key file named by each target's openvpn-key=,
// once for each distinct path however many lines use it, so that a wrong
// path or a damaged file is found before any scanning starts. name is the
// list's name, for error messages. The key itself is never shown.
func loadTargetKeys(targets []target, name string) error {
	loaded := map[string]*openvpn.Key{}
	for i, t := range targets {
		if t.OpenVPNKeyFile == "" {
			continue
		}
		key, done := loaded[t.OpenVPNKeyFile]
		if !done {
			var err error
			key, err = openvpn.LoadKey(t.OpenVPNKeyFile)
			if err != nil {
				return fmt.Errorf("line %d of %s has an openvpn-key= that cannot be used. %s", t.Line, name, startSentence(err.Error()))
			}
			loaded[t.OpenVPNKeyFile] = key
		}
		targets[i].OpenVPNKey = key
	}
	return nil
}

// readTargetsFrom reads the list described at the top of this file. Input
// that starts with "<" (after any spaces) is nmap's XML output, or some other
// XML: it is refused, with a pointer to "hordwise nmap-to-list".
func readTargetsFrom(input io.Reader, name string) ([]target, error) {
	// Look at the start without taking it out of the reader, so the list
	// is read from the very beginning (and the line numbers in error
	// messages stay right).
	reader := bufio.NewReaderSize(textfile.Reader(input), 64*1024)
	start, _ := reader.Peek(64 * 1024) // less, if the input is shorter
	start = bytes.TrimLeft(start, " \t\r\n")
	if bytes.HasPrefix(start, []byte("<")) {
		return nil, fmt.Errorf("%s looks like XML (nmap's output?), not a list of targets. Turn it into a list with the first of these commands, read the list, and then scan it with the second:\n"+
			"  hordwise nmap-to-list %s > targets.txt\n"+
			"  hordwise scan --targets targets.txt", name, quoted(name))
	}
	return parseTargets(reader, name)
}

// parseTargets reads targets, one per line (see the top of this file).
// name is the file's name, for error messages.
func parseTargets(reader io.Reader, name string) ([]target, error) {
	targets := []target{}
	lines := bufio.NewScanner(reader)
	for number := 1; lines.Scan(); number++ {
		// Split the line into fields. A # that is not in quotes starts a
		// comment, so a blank or comment-only line has no fields.
		// The mark Windows puts at the start of a file is in the middle of a
		// list that was joined from several.
		fields, err := splitFields(strings.TrimPrefix(lines.Text(), "\uFEFF"))
		if err != nil {
			return nil, fmt.Errorf("there is a mistake in line %d of %s. %s", number, name, startSentence(err.Error()))
		}
		if len(fields) == 0 {
			continue
		}

		// The fields are the address part and the settings.
		address := []string{}
		t := target{Line: number}
		for _, field := range fields {
			setting, value, isSetting := strings.Cut(field, "=")
			switch {
			case !isSetting:
				address = append(address, field)
			case setting == "protocol":
				// Checked now, so that a misspelling is not found only when
				// this line's turn comes, after the lines before it.
				if value != "" && !slices.Contains(scanner.AllProtocols(), value) {
					return nil, fmt.Errorf("line %d of %s has the unknown protocol %q. Use one of %s", number, name, value, strings.Join(scanner.AllProtocols(), ", "))
				}
				t.Protocol = value
			case setting == "sni":
				t.ServerName = value
			case setting == "site":
				t.Site = value
			case setting == "openvpn-key":
				if value == "" {
					return nil, fmt.Errorf("line %d of %s has openvpn-key= without a file name", number, name)
				}
				t.OpenVPNKeyFile = value
			case setting == "timeout":
				timeout, err := time.ParseDuration(value)
				if err != nil || timeout <= 0 {
					return nil, fmt.Errorf("line %d of %s has timeout=%s. Use a length of time above zero, such as 10s or 1m30s", number, name, value)
				}
				t.Timeout = timeout
			case setting == "redirect-check":
				switch value {
				case scanner.RedirectAuto, scanner.RedirectOn, scanner.RedirectOff:
					t.RedirectCheck = value
				default:
					return nil, fmt.Errorf("line %d of %s has redirect-check=%s. Use auto, on or off", number, name, value)
				}
			case setting == "quic-check":
				switch value {
				case scanner.QUICCheckOn, scanner.QUICCheckOff:
					t.QUICCheck = value
				default:
					return nil, fmt.Errorf("line %d of %s has quic-check=%s. Use on or off", number, name, value)
				}
			default:
				return nil, fmt.Errorf("line %d of %s has the unknown setting %q. The settings protocol=, sni=, site=, openvpn-key=, timeout=, redirect-check= and quic-check= can follow a port", number, name, setting)
			}
		}
		// A key does nothing for any other protocol: say so, as a typo.
		if t.OpenVPNKeyFile != "" && t.Protocol != "" && t.Protocol != openvpn.Name {
			return nil, fmt.Errorf("line %d of %s has both openvpn-key=, which is for OpenVPN servers, and protocol=%s. Keep one of them", number, name, t.Protocol)
		}
		host, port, err := hostAndPort(address)
		if err != nil {
			return nil, fmt.Errorf("there is a mistake in line %d of %s. %s", number, name, startSentence(err.Error()))
		}
		t.Host, t.Port = host, port
		targets = append(targets, t)
	}
	if err := lines.Err(); err != nil {
		return nil, textfile.Unreadable(name, err)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%s has no targets in it", name)
	}
	return targets, nil
}

// targetOptions returns the options for scanning one target: the settings
// from the command line, with any the target's own line gives on top.
func targetOptions(template scanner.Options, t target) scanner.Options {
	options := template
	options.Host, options.Port = t.Host, t.Port
	if t.Protocol != "" {
		options.Protocol = t.Protocol
	}
	if t.ServerName != "" {
		options.ServerName = t.ServerName
	}
	if t.OpenVPNKey != nil {
		options.OpenVPNKey = t.OpenVPNKey
	}
	if t.Timeout > 0 {
		options.Timeout = t.Timeout
	}
	if t.RedirectCheck != "" {
		options.RedirectCheck = t.RedirectCheck
	}
	if t.QUICCheck != "" {
		options.QUICCheck = t.QUICCheck
	}
	return options
}

// splitFields splits a line at spaces and tabs, except that text in double
// quotes stays together and loses its quotes, so a value can hold spaces:
// openvpn-key="C:\Program Files\OpenVPN\ta.key" is one field. A # outside
// quotes starts a comment, which is dropped.
func splitFields(line string) ([]string, error) {
	fields := []string{}
	field := strings.Builder{}
	inField, inQuotes := false, false
scan:
	for _, r := range line {
		switch {
		case r == '#' && !inQuotes:
			break scan
		case r == '"':
			inQuotes, inField = !inQuotes, true
		case (r == ' ' || r == '\t') && !inQuotes:
			if inField {
				fields = append(fields, field.String())
				field.Reset()
				inField = false
			}
		default:
			field.WriteRune(r)
			inField = true
		}
	}
	if inQuotes {
		return nil, fmt.Errorf("a double quote is not closed")
	}
	if inField {
		fields = append(fields, field.String())
	}
	return fields, nil
}

// scanTargets scans every target, at most parallel at a time. template
// holds the settings from the command line; each target's own settings
// override them; pol judges what is found. Each result is passed to done as soon as it is ready
// (report, or err if the scan could not start), with the target's place
// in the list (0 for the first), so results that finish out of order can
// be put back in the list's order. done is never called by two scans at
// once, so it can print and save without mixing them up.
func scanTargets(targets []target, template scanner.Options, pol *policy.Policy, parallel int, done func(int, target, *netreport.Service, error)) {
	work := make(chan int) // each target's place in the list
	var finished sync.WaitGroup
	var oneAtATime sync.Mutex

	for worker := 0; worker < parallel; worker++ {
		finished.Add(1)
		go func() {
			defer finished.Done()
			for place := range work {
				t := targets[place]
				report, err := scanOne(targetOptions(template, t), pol)

				oneAtATime.Lock()
				done(place, t, report, err)
				oneAtATime.Unlock()
			}
		}()
	}

	for place := range targets {
		work <- place
	}
	close(work)
	finished.Wait()
}

// scan is scanner.Scan. (A variable so that a test can make it fail.)
var scan = scanner.Scan

// scanOne scans one target of a list and judges what was seen with the
// policy. A fault in either becomes that target's error, and the rest of the
// list is still scanned.
func scanOne(options scanner.Options, pol *policy.Policy) (report *netreport.Service, err error) {
	fault := crash.Catch(func() {
		if report, err = scan(options); err == nil {
			judge.Server(pol, report)
		}
	})
	if fault != nil {
		return nil, fault
	}
	return report, err
}

// targetName writes a target for messages, for example "example.com port 443".
func targetName(t target) string {
	host := t.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + " port " + t.Port
}
