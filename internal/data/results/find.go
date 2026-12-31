package results

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// FindAll picks every server, client or machine a person may mean by name
// from the newest records (as Latest returns them), for "report file --name
// name". The name is matched without regard to case, against every way of
// naming the record (see Names), and a server's also as the target of a scan,
// however it is written (see splitTarget). Several can match: one host on two ports or
// at two sites, or two kinds of client at one address, which no name could
// tell apart. It is an error if nothing matches, and the error lists what the
// file holds.
func FindAll(servers, clients, hosts []Record, name string) ([]Record, error) {
	wanted := strings.ToLower(strings.TrimSpace(name))
	if wanted == "" {
		return nil, fmt.Errorf("--name needs the name of a service, client or machine")
	}
	host, port := splitTarget(wanted)
	var matches []Record
	var all []string
	for _, group := range [][]Record{servers, clients, hosts} {
		for _, record := range group {
			all = append(all, Label(record))
			if hasName(record, wanted) || isTarget(record, host, port) {
				matches = append(matches, record)
			}
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no result has the name %q. The file has results for %s", name, joinSorted(all))
	}
	return matches, nil
}

// hasName says whether one of a record's names is wanted, which is in small letters.
func hasName(record Record, wanted string) bool {
	for _, name := range Names(record) {
		if strings.ToLower(name) == wanted {
			return true
		}
	}
	return false
}

// isTarget says whether a record is the scan of this host and port, or of this host
// if port is "". Both are as splitTarget gives them.
func isTarget(record Record, host, port string) bool {
	if record.Kind != KindService || host == "" {
		return false
	}
	target := record.Service.Target
	return hostKey(target.Host) == host && (port == "" || target.Port.String() == port)
}

// splitTarget reads a name as the command line of a scan is read: "example.com 443",
// "example.com:443", "[2001:db8::1]:443" and "2001:db8::1 443" all have a port. A host
// alone has none, and port is then "". The host is in the form that keys hold (see
// hostKey), and the port has no zeros in front. A name that is no target, such as a
// machine's, is given as a host, which no server has.
func splitTarget(name string) (host, port string) {
	host = name
	if words := strings.Fields(name); len(words) == 2 {
		host, port = words[0], words[1]
	} else if before, after, err := net.SplitHostPort(name); err == nil {
		host, port = before, after
	}
	if number, err := strconv.Atoi(port); err == nil {
		port = strconv.Itoa(number)
	}
	if inside, found := strings.CutPrefix(host, "["); found {
		host = strings.TrimSuffix(inside, "]")
	}
	return hostKey(host), port
}

// Label names a record of any kind for people to read: ServerLabel,
// ClientLabel or HostLabel (a machine is shown as "machine <name>", so it is
// clear what kind it is).
func Label(record Record) string {
	switch record.Kind {
	case KindService:
		return ServerLabel(record)
	case KindClient:
		return ClientLabel(record)
	}
	return "machine " + HostLabel(record)
}

// Names lists every name that --name accepts for a record. The first is
// the label shown in the lists of choices (see Label). A server also answers to
// "host:port" and to its host name alone, a client to its IP address, and a machine to its host name and
// its machine ID.
func Names(record Record) []string {
	switch record.Kind {
	case KindService:
		target := record.Service.Target
		return []string{ServerLabel(record), target.Host + ":" + target.Port.String(), target.Host}
	case KindClient:
		return []string{ClientLabel(record), record.Client.Client.IPAddress}
	case KindMachine:
		return []string{"machine " + HostLabel(record), HostLabel(record), record.Machine.Machine.HostName, record.MachineID}
	}
	return nil
}

// joinSorted makes a list of labels for an error message, sorted and
// without repeats, so the message is the same each time.
func joinSorted(labels []string) string {
	sort.Strings(labels)
	out := labels[:0:0]
	for i, label := range labels {
		if i == 0 || label != labels[i-1] {
			out = append(out, label)
		}
	}
	return strings.Join(out, "; ")
}
