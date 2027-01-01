// Package results keeps a history of scans in one file, so that results
// from many servers (and many runs, on many machines) can be put together
// into one environment-wide CBOM.
//
// # THE FILE
//
// The file is "JSON Lines": one complete JSON record per line, added to the
// end after each scan (hordwise --save results.jsonl). Nothing already
// in the file is ever changed, so:
//
//   - The history is kept: every scan is there, with its time.
//   - A crash, a full disk or a USB stick pulled out mid-write can damage
//     at most the last line. Reading skips a damaged line and says so.
//   - The file can be read without hordwise: each line is ordinary JSON
//     (for example with jq, PowerShell's ConvertFrom-Json, or any editor).
//
// Each record is one of four kinds:
//
//	service  a scan of a service: the full report
//	client   a client seen in listening mode: the full client report
//	machine  a scan of the machine hordwise ran on (hordwise host)
//	error    a target that could not be scanned (host not found, nothing
//	         listening, and so on)
//
// Latest picks the newest result for each server, client and host, which is what
// the environment CBOM is built from (hordwise report results.jsonl --format cbom).
//
// # TELLING SERVERS APART
//
// A server is normally known by its host name (or address) and port, so
// scanning www.example.com:443 from two machines gives one server, with
// the newer result winning. Two things can make the same name mean two
// different servers, and records carry what is needed for both:
//
//   - The machine. "localhost", 127.0.0.1 and ::1 mean "this machine", so
//     localhost:443 scanned on two machines is two servers. Each record
//     says which machine made it (Origin: the host name, and a machine ID
//     that does not clash; see package
//     scan/machineid), and for these local targets,
//     and for every client seen in listening mode, the machine is part of
//     the key.
//   - The site. Private addresses and internal names are reused: 10.0.0.5
//     in London and 10.0.0.5 in Leeds are different servers, even when the
//     same laptop scans both. Only the person scanning knows which network
//     they are on, so they can say with --site (or site= in a targets
//     file). When a record has a site, it is part of the key. Without one,
//     a name or address of one network only (ownNetworkOnly: "web01",
//     10.0.0.5) is told apart by the machine that scanned instead.
package results

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
	"uuid"

	"strconv"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/util/emptylists"
	"github.com/hordwise/hordwise/internal/util/textfile"
	"github.com/hordwise/hordwise/internal/util/version"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// The kinds of record.
const (
	KindService = "service"
	KindClient  = "client"
	KindMachine = "machine"
	KindError   = "error"

	// KindReadiness is the overview of a whole results file, as "hordwise
	// report --format json" prints it (package jsonreport). It is never in a
	// results file, and is skipped if printed reports are read as one.
	KindReadiness = "readiness"
)

// CurrentFormat is the format of the records this version writes. It goes
// up only when a record's meaning changes in a way an older reader would
// get wrong; a new field does not need it, as readers ignore fields they do
// not know.
//
// Within a format a field is never removed or renamed, and what its value
// means never changes. A new field is added instead. Read skips a record of an
// earlier format, and says so.
//
// A record holds what was seen and nothing worked out from it, such as the
// policy's verdicts. A value that may be unknown is written as null, never left
// out and never as false or 0, and ports and sizes are numbers (package scalar).
// The JSON report is the same record, with what was worked out in a block of its
// own (package jsonreport).
const CurrentFormat = 1

// Where a machine ID came from (Origin.IDSource).
const (
	IDFromSystem   = "system"   // the operating system's machine ID
	IDFromMAC      = "mac"      // a network card's hardware address
	IDFromHostName = "hostname" // the host name, when nothing better was found
	IDFromOption   = "option"   // given with --machine
)

// Origin says which machine made a record.
type Origin struct {
	Name     string // the host name (or the --machine name), for people to read
	ID       string // a short identity that does not clash, for telling machines apart
	IDSource string // where ID came from: system, mac, hostname or option
}

// Record is one line of the results file.
type Record struct {
	// Kind is "service", "client", "machine" or "error".
	Kind string `json:"record"`

	// Format is the record's format (CurrentFormat when written by this
	// version).
	Format int `json:"format"`

	// HordwiseVersion is the version of hordwise that wrote the record
	// ("v0.5.0", or "dev ..." for a development build).
	HordwiseVersion string `json:"hordwise_version,omitempty"`

	// RecordID tells this record from every other, so that one received
	// twice can be recognised. RunID is shared by the records of one run of
	// hordwise: a list of targets, a host scan or a listening session.
	// Both are UUIDs, made here by the hordwise that writes the record. They identify;
	// they prove nothing about who sent a record.
	RecordID string `json:"record_id,omitempty"`
	RunID    string `json:"run_id,omitempty"`

	// RunTargets is how many targets the run set out to scan, each of which
	// makes one record, so that a missing one can be noticed. nil (null)
	// where it is not known: a listening session, whose clients nobody can
	// count in advance. The command that scans sets it, except for a host scan, which is always 1.
	RunTargets *int `json:"run_targets"`

	// SavedAt is when the record was written.
	SavedAt time.Time `json:"saved_at"`

	// ScannedFrom is the name of the machine hordwise ran on, useful
	// when the program is carried from machine to machine.
	ScannedFrom string `json:"scanned_from,omitempty"`

	// MachineID identifies that machine without clashing (host names
	// can), and MachineIDSource says where it came from (see machine.go).
	MachineID       string `json:"machine_id,omitempty"`
	MachineIDSource string `json:"machine_id_source,omitempty"`

	// Site is the network the scan was made in, if given with --site or
	// site=, so reused private addresses can be told apart.
	Site string `json:"site,omitempty"`

	// Service is the report of a server scan (kind "service").
	Service *netreport.Service `json:"service_report,omitempty"`

	// Client is the report on a client (kind "client").
	Client *netreport.Client `json:"client_report,omitempty"`

	// Machine is the report on the machine hordwise ran on (kind "machine").
	Machine *machinereport.Report `json:"machine_report,omitempty"`

	// Target and Error describe a failed scan (kind "error").
	Target *FailedTarget `json:"target,omitempty"`
	Error  string        `json:"error,omitempty"`
}

// FailedTarget says which target could not be scanned.
type FailedTarget struct {
	Host string      `json:"host"`
	Port scalar.Port `json:"port"`
}

// NewServiceRecord, NewClientRecord, NewMachineRecord and NewErrorRecord make a
// record of each kind, stamped with the time, the machine (see Origin) and the
// site ("" if none was given). The record holds the report itself, not a copy;
// what was judged about it is not written with it (see package jsonreport).
func NewServiceRecord(report *netreport.Service, from Origin, site string) Record {
	record := newRecord(KindService, from, site)
	record.Service = report
	emptylists.Fill(record.Service)
	return record
}

func NewClientRecord(report *netreport.Client, from Origin, site string) Record {
	record := newRecord(KindClient, from, site)
	record.Client = report
	emptylists.Fill(record.Client)
	return record
}

func NewMachineRecord(report *machinereport.Report, from Origin, site string) Record {
	record := newRecord(KindMachine, from, site)
	record.Machine = report
	one := 1
	record.RunTargets = &one
	emptylists.Fill(record.Machine)
	return record
}

func NewErrorRecord(host, port string, err error, from Origin, site string) Record {
	record := newRecord(KindError, from, site)
	record.Target = &FailedTarget{Host: host, Port: scalar.ParsePort(port)}
	record.Error = err.Error()
	return record
}

// runID is this run's RunID: one for as long as the program runs.
var runID = uuid.NewV7().String()

func newRecord(kind string, from Origin, site string) Record {
	return Record{
		Kind:            kind,
		Format:          CurrentFormat,
		HordwiseVersion: version.String(),
		// Version 7 sorts roughly by time, which suits a database's
		// index. Nothing here relies on that order.
		RecordID:        uuid.NewV7().String(),
		RunID:           runID,
		SavedAt:         time.Now().UTC().Truncate(time.Second),
		ScannedFrom:     from.Name,
		MachineID:       from.ID,
		MachineIDSource: from.IDSource,
		Site:            strings.TrimSpace(site),
	}
}

// CheckWritable tests that records can be added to the file, creating it if
// it is missing, so that a mistake in the path is found before a scan that
// may take minutes, not after. It adds nothing to the file.
func CheckWritable(path string) error {
	// A pipe ("--save /dev/stdout" in a pipeline) cannot be checked without
	// harm: opening it waits for a program at the other end, and closing it
	// again tells that program that all has been sent.
	if info, err := os.Stat(path); err == nil && info.Mode()&os.ModeNamedPipe != 0 {
		return nil
	}
	file, err := openForAppend(path)
	if err != nil {
		return err
	}
	defer file.Close()
	// Records added to a UTF-16 file could not be read back. The file is
	// looked at only now, when it is known to be safe to open (open.go). One
	// that may be added to but not read cannot be looked at, and is let past.
	if reader := reopen(file, path); reader != nil {
		defer reader.Close()
		if utf16, err := textfile.StartsUTF16(reader); err == nil && utf16 {
			return errUTF16
		}
	}
	return nil
}

// Append adds one record to the end of the file, creating the file if it
// does not exist. The record is written with a single write, so two
// hordwise runs adding to the same local file at once do not mix their
// lines up. (On a network share that is not guaranteed; a mixed-up line is
// skipped when the file is read.)
//
// If an earlier write was cut short, the file's last line has no end. The
// record is then written with a line break before it: added to the damaged line,
// it would be skipped with it.
func Append(path string, record Record) error {
	line, err := encodeLine(record)
	if err != nil {
		return err
	}

	file, err := openForAppend(path)
	if err != nil {
		return err
	}
	if endsMidLine(file, path) {
		line = append([]byte{'\n'}, line...)
	}
	if _, err := file.Write(line); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// reopen opens for reading the results file that is open for adding to. It gives nil if that
// cannot be done, if it is no ordinary file, or if the name now leads to another file: someone
// who can write to the folder could have changed it since, to a pipe that never answers, say.
func reopen(file *os.File, path string) *os.File {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	if now, err := os.Stat(path); err != nil || !os.SameFile(info, now) {
		return nil
	}
	// O_NONBLOCK, so that a pipe put there this instant is no wait. Windows ignores it.
	reader, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	if opened, err := reader.Stat(); err != nil || !os.SameFile(info, opened) {
		reader.Close()
		return nil
	}
	return reader
}

// endsMidLine says whether the last line of the results file has no line break
// at its end. file is open for adding to only, so the file is opened again to
// read its last byte. If that cannot be done (a file that may be added to but
// not read), the answer is no, as for a file that is whole.
func endsMidLine(file *os.File, path string) bool {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return false
	}
	reader := reopen(file, path)
	if reader == nil {
		return false
	}
	defer reader.Close()
	last := make([]byte, 1)
	if _, err := reader.ReadAt(last, info.Size()-1); err != nil {
		return false
	}
	return last[0] != '\n'
}

// WriteLine writes one record, as one line of JSON, to w (standard output,
// for "--save -"), with a single write like Append.
func WriteLine(w io.Writer, record Record) error {
	line, err := encodeLine(record)
	if err != nil {
		return err
	}
	_, err = w.Write(line)
	return err
}

// encodeLine gives the record as one line of JSON ending in a newline.
func encodeLine(record Record) ([]byte, error) {
	line, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	return append(line, '\n'), nil
}

// Read reads every record in the file, oldest first. Lines that cannot be
// read (damaged, or not hordwise records) are skipped, and each is
// counted in the returned warnings. One more warning says if the file
// holds things this version does not know, which a newer one wrote.
func Read(path string) ([]Record, []string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()

	records := []Record{}
	warnings := []string{}
	var damaged, strangers, older skippedLines // not results, of a kind that is not known, and of an earlier format
	newest := 0                                // the highest format seen, to warn once if it is too new
	// The first field found that this version does not know, and the
	// version that wrote it.
	unknown, unknownFrom := "", ""
	// A bufio.Reader rather than a bufio.Scanner, because one report can
	// be longer than a Scanner's line limit.
	reader := bufio.NewReader(textfile.Reader(file)) // PowerShell may have joined several
	for lineNumber := 1; ; lineNumber++ {
		line, err := reader.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			record, field, decodeErr := decodeRecord(line, unknown == "")
			switch {
			case decodeErr == nil && record.Kind == KindReadiness:
			case decodeErr != nil:
				damaged.add(lineNumber)
			case record.HordwiseVersion == "":
				// Every record names the version that saved it, and other programs write JSON
				// Lines too.
				damaged.add(lineNumber)
			case record.Format < CurrentFormat:
				older.add(lineNumber)
			case !record.valid() && !record.knownKind():
				strangers.add(lineNumber)
			case !record.valid():
				damaged.add(lineNumber)
			default:
				records = append(records, record)
				newest = max(newest, record.Format)
				if field != "" {
					unknown, unknownFrom = field, record.HordwiseVersion
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return records, warnings, err
		}
	}
	if damaged.count > 0 && len(records)+older.count+strangers.count == 0 {
		return nil, nil, &NotResultsError{path}
	}
	if damaged.count > 0 {
		reason := "as they are damaged or are not Hordwise results"
		if damaged.count == 1 {
			reason = "as it is damaged or is not a Hordwise result"
		}
		warnings = append(warnings, damaged.warning(path, reason))
	}
	if older.count > 0 {
		saved, again := "them", "those services and machines"
		if older.count == 1 {
			saved, again = "it", "that service or machine"
		}
		warnings = append(warnings, older.warning(path, "as an older version of Hordwise saved "+saved)+". To see the results, scan "+again+" again")
	}
	if strangers.count > 0 {
		warnings = append(warnings, strangers.warning(path, "as this version of Hordwise does not know that kind of result")+". Use a newer version to read the whole file")
	}
	switch {
	case newest > CurrentFormat:
		warnings = append(warnings, fmt.Sprintf("%s was written by a newer version of Hordwise (its record format is %d, and this version knows up to %d). "+
			"Some answers may be missing or wrong. Use a newer version to read it", path, newest, CurrentFormat))
	case unknown != "":
		warnings = append(warnings, fmt.Sprintf("%s was probably written by a newer version of Hordwise (%s), as it has something that this version does not know (%q). "+
			"This report leaves it out. To see everything, use the newest version", path, unknownFrom, unknown))
	}
	return records, warnings, nil
}

// NotResultsError means that no line of a file is a result. The file is probably
// another kind of file, named by mistake.
type NotResultsError struct{ path string }

func (e *NotResultsError) Error() string {
	return e.path + " has no Hordwise results. It may be another kind of file, or damaged"
}

// skippedLines counts the lines of a file that were passed over for one reason, and
// keeps the numbers of the first few. One warning covers them all, as a file named by
// mistake may have thousands.
type skippedLines struct {
	count int
	first []string
}

func (s *skippedLines) add(line int) {
	const named = 5
	if s.count++; s.count <= named {
		s.first = append(s.first, strconv.Itoa(line))
	}
}

// warning is "2 lines of x.jsonl were skipped, REASON (lines 3 and 7)", or
// "line 3 of x.jsonl was skipped, REASON".
func (s *skippedLines) warning(path, reason string) string {
	lines := "lines " + wording.List(s.first)
	if s.count > len(s.first) {
		lines = "the first are " + lines
	}
	if s.count == 1 {
		return fmt.Sprintf("line %s of %s was skipped, %s", s.first[0], path, reason)
	}
	return fmt.Sprintf("%s of %s %s skipped, %s (%s)", wording.Count(s.count, "line"), path, wording.Were(s.count), reason, lines)
}

// printedRecord is a record as "--format json" prints it, with what Hordwise
// says about it. That is worked out again, so it is let past and not kept.
type printedRecord struct {
	Record
	Judged    json.RawMessage `json:"judged"`
	Readiness json.RawMessage `json:"readiness_report"`
}

// decodeRecord reads one line of a results file. With lookForUnknown it also
// gives the name of a field this version has no place for, "" if it knows
// them all. A newer version adds fields without changing the format (see
// CurrentFormat), so this is the only sign of them.
//
// Looking costs nothing for a line with no such field: it is decoded once,
// strictly. Any other line is decoded again in the ordinary way.
func decodeRecord(line []byte, lookForUnknown bool) (record Record, unknown string, err error) {
	if lookForUnknown {
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.DisallowUnknownFields()
		var printed printedRecord
		strictErr := decoder.Decode(&printed)
		if strictErr == nil && len(bytes.TrimSpace(line[decoder.InputOffset():])) == 0 {
			return printed.Record, "", nil
		}
		if strictErr != nil {
			// encoding/json has no error type for this, only the text.
			if name, found := strings.CutPrefix(strictErr.Error(), "json: unknown field "); found {
				unknown = strings.Trim(name, `"`)
			}
		}
	}
	err = json.Unmarshal(line, &record)
	return record, unknown, err
}

// knownKind says whether this version knows the record's kind.
func (r Record) knownKind() bool {
	switch r.Kind {
	case KindService, KindClient, KindMachine, KindError:
		return true
	}
	return false
}

// valid says whether a record has the part its kind needs.
func (r Record) valid() bool {
	switch r.Kind {
	case KindService:
		return r.Service != nil
	case KindClient:
		return r.Client != nil
	case KindMachine:
		return r.Machine != nil
	case KindError:
		return r.Target != nil
	}
	return false
}

// Latest picks the newest result for each server, each client and each
// host (machine scanned with "hordwise host"), which is the current
// state of the environment. Older results of the same
// server stay in the file as history, but are not returned.
//
// Servers are told apart by host, port and TLS server name (two names on
// one address can have different certificates and settings), plus the site
// and, for local targets such as localhost, the machine. Clients are told
// apart by IP address, the port they connected to, the protocol, for SSH
// the client's banner (which names its software), the machine they
// connected to, and the site. Hosts are told apart by machine and site.
// See ServerKey, ClientKey and HostKey.
//
// failed lists the targets whose newest record is a failure, each with the
// error and when it happened, so the CBOM can say they are missing. A
// failure does not hide an older successful scan of the same target: that
// older result is still returned, and the failure is listed too.
func Latest(records []Record) (servers, clients, hosts []Record, failed []string) {
	newestServer := map[string]Record{}
	newestClient := map[string]Record{}
	newestHost := map[string]Record{}
	// Both by targetKey. A failure is kept only while no success is newer.
	newestFailure := map[string]Record{}
	lastSuccess := map[string]time.Time{}

	// Records are in the order they were written, so when two have the
	// same time, the later one wins ("not before" rather than "after").
	for _, record := range records {
		switch record.Kind {
		case KindService:
			key := ServerKey(record)
			if !record.SavedAt.Before(newestServer[key].SavedAt) {
				newestServer[key] = record
			}
			target := targetKey(record.Service.Target.Host, record.Service.Target.Port.String(), record)
			if !record.SavedAt.Before(lastSuccess[target]) {
				lastSuccess[target] = record.SavedAt
			}
			if !record.SavedAt.Before(newestFailure[target].SavedAt) {
				delete(newestFailure, target)
			}
		case KindClient:
			key := ClientKey(record)
			if !record.SavedAt.Before(newestClient[key].SavedAt) {
				newestClient[key] = record
			}
		case KindMachine:
			key := HostKey(record)
			if !record.SavedAt.Before(newestHost[key].SavedAt) {
				newestHost[key] = record
			}
		case KindError:
			key := targetKey(record.Target.Host, record.Target.Port.String(), record)
			if !record.SavedAt.Before(newestFailure[key].SavedAt) && !record.SavedAt.Before(lastSuccess[key]) {
				newestFailure[key] = record
			}
		}
	}

	for _, record := range newestServer {
		servers = append(servers, record)
	}
	for _, record := range newestClient {
		clients = append(clients, record)
	}
	for _, record := range newestHost {
		hosts = append(hosts, record)
	}
	for _, record := range newestFailure {
		failed = append(failed, failedLabel(record)+": "+record.Error)
	}

	// Sort, so the CBOM comes out the same each time.
	sort.Slice(servers, func(i, j int) bool { return ServerKey(servers[i]) < ServerKey(servers[j]) })
	sort.Slice(clients, func(i, j int) bool { return ClientKey(clients[i]) < ClientKey(clients[j]) })
	sort.Slice(hosts, func(i, j int) bool { return HostKey(hosts[i]) < HostKey(hosts[j]) })
	sort.Strings(failed)
	return servers, clients, hosts, failed
}

// BySite keeps only the records made at the given site (any case), for
// an environment CBOM of one site (hordwise report ... --site london).
func BySite(records []Record, site string) []Record {
	kept := []Record{}
	for _, record := range records {
		if strings.EqualFold(record.Site, strings.TrimSpace(site)) {
			kept = append(kept, record)
		}
	}
	return kept
}

// ServerKey identifies a server, for example:
//
//	www.example.com:443                    an ordinary server
//	192.0.2.10:443:www.example.com         asked for by a name that is not the host
//	www.example.com:443/udp/quic           a service over UDP
//	10.0.0.5:443|site=london               scanned with --site london
//	localhost:443|machine=3f2a9c0d41b7e865 a local target, which depends on the machine
func ServerKey(record Record) string {
	report := record.Service
	host, name := hostKey(report.Target.Host), hostKey(report.Target.Name)
	key := host + ":" + report.Target.Port.String()
	// The name may be the host again, without the dot that may end it.
	if name != "" && name != host {
		key += ":" + name
	}
	// What answers over UDP is another service than what answers over TCP
	// on a port of the same number.
	if report.Transport() == netreport.TransportUDP {
		key += "/udp/" + report.Protocol
	}
	return key + placeKey(needsMachine(report.Target.Host, record), record)
}

// hostKey is a host as keys hold it, the same however it was typed: a name in
// small letters, without the dot that may end a full DNS name, and an address in
// its usual form ("2001:db8::1" for "2001:0DB8:0:0::1").
func hostKey(host string) string {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.String()
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// ClientKey identifies a client: its IP address, the address it connected
// to, its protocol, how it introduced itself, then the site and the machine. The
// machine is always included, because a listener belongs to the machine
// it runs on: ":8443" on two machines is two different places.
func ClientKey(record Record) string {
	report := record.Client
	key := report.Client.IPAddress + ">" + report.ListeningOn + ":" + report.Protocol
	if report.StartTLS != "" {
		key += "+" + report.StartTLS
	}
	if report.Introduced != "" {
		key += ":" + report.Introduced
	}
	return key + placeKey(true, record)
}

// HostKey identifies a machine scanned with "hordwise host": the
// machine, plus the site if one was given, for example
// "machine=3f2a9c0d41b7e865" or "site=london|machine=3f2a9c0d41b7e865".
// Rescanning the same machine replaces the older result.
func HostKey(record Record) string {
	return strings.TrimPrefix(placeKey(true, record), "|")
}

// HostLabel names a machine for people to read, for example "web01" or
// "web01 at london".
func HostLabel(record Record) string {
	label := record.Machine.Machine.HostName
	if label == "" {
		label = machineName(record)
	}
	if record.Site != "" {
		label += " at " + record.Site
	}
	return label
}

// targetKey identifies a target for matching failures with successes. It
// uses the host that was asked for, so a server scanned and a failure of the
// same host and port (at the same site and machine, see needsMachine) match.
func targetKey(host, port string, record Record) string {
	return hostKey(host) + " " + port + placeKey(needsMachine(host, record), record)
}

// placeKey is the part of a key that says where: the site, if one was
// given, and the machine, if withMachine (see needsMachine; and always for
// clients and hosts).
func placeKey(withMachine bool, record Record) string {
	key := ""
	if record.Site != "" {
		key += "|site=" + strings.ToLower(record.Site)
	}
	if withMachine {
		key += "|machine=" + machineKey(record)
	}
	return key
}

// machineKey is the machine part of a key: the machine ID, or for records
// written before machine IDs were saved, the machine's name.
func machineKey(record Record) string {
	switch {
	case record.MachineID != "":
		return record.MachineID
	case record.ScannedFrom != "":
		return strings.ToLower(record.ScannedFrom)
	}
	return "unknown"
}

// HostAndPort is a target's host and port as people write them, with an IPv6
// address in square brackets: "web.example:443", "[2001:db8::1]:443".
func HostAndPort(target netreport.Target) string {
	if strings.Contains(target.Host, ":") {
		return "[" + target.Host + "]:" + target.Port.String()
	}
	return target.Host + ":" + target.Port.String()
}

// ServerLabel names a server for people to read, for example
// "www.example.com:443", "10.0.0.5:443 at london" or
// "localhost:443 (scanned from server1)".
func ServerLabel(record Record) string {
	report := record.Service
	label := HostAndPort(report.Target)
	if report.Target.Name != "" {
		label += " (" + report.Target.Name + ")"
	}
	if report.Protocol == netreport.ProtocolQUIC {
		label += " over QUIC"
	}
	if report.Protocol == netreport.ProtocolDTLS {
		label += " over DTLS"
	}
	if report.Protocol == netreport.ProtocolTLS && report.Transport() == netreport.TransportUDP {
		label += " over UDP"
	}
	return label + where(report.Target.Host, record)
}

// HTTP3Record is the HTTP/3 (QUIC) service that a web server's record holds, as
// a record of its own: it is named and matched as if it had been scanned alone.
// ok is false if there is none.
func HTTP3Record(record Record) (quic Record, ok bool) {
	if record.Service == nil || record.Service.QUICScan == nil {
		return Record{}, false
	}
	quic = record
	quic.Service = record.Service.QUICScan
	return quic, true
}

// ClientLabel names a client for people to read, for example
// "client 192.0.2.9 (connected to laptop1, port 8443)". The port is the one
// Hordwise listened on, which is part of ClientKey; the client's own changes
// with every connection.
func ClientLabel(record Record) string {
	label := "client " + record.Client.Client.IPAddress
	if record.Site != "" {
		label += " at " + record.Site
	}
	label += " (connected to " + machineName(record)
	if _, port, err := net.SplitHostPort(record.Client.ListeningOn); err == nil && port != "" {
		label += ", port " + port
	}
	return label + ")"
}

// where is the readable form of placeKey for a server: " at <site>" and,
// where the machine is part of the key, " (scanned from <machine>)". It is not
// "on <machine>", as the server can be another computer on its network.
func where(host string, record Record) string {
	text := ""
	if record.Site != "" {
		text += " at " + record.Site
	}
	if needsMachine(host, record) {
		text += " (scanned from " + machineName(record) + ")"
	}
	return text
}

// failedLabel names a target that could not be scanned, and says when that was:
// "10.0.0.5:443 (scanned from server1 on 2026-12-26 at 09:42 UTC)".
func failedLabel(record Record) string {
	label := HostAndPort(netreport.Target{Host: record.Target.Host, Port: record.Target.Port})
	if record.Site != "" {
		label += " at " + record.Site
	}
	label += " (scanned "
	if needsMachine(record.Target.Host, record) {
		label += "from " + machineName(record) + " "
	}
	return label + "on " + record.SavedAt.UTC().Format("2006-01-02 at 15:04 UTC") + ")"
}

// machineName names the machine that made a record, for people to read.
func machineName(record Record) string {
	switch {
	case record.ScannedFrom != "":
		return record.ScannedFrom
	case record.MachineID != "":
		return "machine " + record.MachineID
	}
	return "an unknown machine"
}

// needsMachine says whether a server is only known by the machine that
// scanned it as well as by its host: always for the machine itself
// (IsLocal), and for a name or address of one network unless the site says
// which network that was.
func needsMachine(host string, record Record) bool {
	return IsLocal(host) || record.Site == "" && ownNetworkOnly(host)
}

// sharedAddresses are the addresses that providers, and VPNs such as
// Tailscale, reuse behind their own gateways (RFC 6598).
var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// ownNetworkOnly says whether a host means something only on the network it
// is used on, so that two networks can each have their own: a name with no
// dot ("web01"), a ".local" name, or a private, link-local or shared
// address. It goes by the host as typed: a full name that leads to a
// private address is still one name everywhere.
func ownNetworkOnly(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	// An IPv6 address may name its interface ("fe80::1%eth0").
	if address, err := netip.ParseAddr(host); err == nil {
		address = address.Unmap()
		return address.IsPrivate() || address.IsLinkLocalUnicast() || sharedAddresses.Contains(address.WithZone(""))
	}
	return !strings.Contains(host, ".") || strings.HasSuffix(host, ".local")
}

// IsLocal says whether a host always means the machine doing the scan:
// "localhost" (and names under it), a loopback address such as 127.0.0.1
// or ::1, or the "any" address 0.0.0.0 or ::, which also reaches the
// machine itself.
func IsLocal(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}
