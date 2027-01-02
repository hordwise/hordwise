// Package estate builds the post-quantum readiness report of a whole
// environment from a results file: which servers, clients and machines are
// not ready, why, and which server runs on which machine.
//
// Each item has the three answers that head its own report (Summary): its key
// exchange (whether ML-KEM, or sntrup761 for SSH, is used where it can be); its
// certificate or host key; and the two together, overall. They come from the
// same code as the report's (subject.Set and package hostanswer), so the two
// cannot disagree. Item.Answer keeps the older, narrower question, "can
// post-quantum key exchange be used?", for programs that read the JSON. All
// of it is worked out from the facts in the reports. The security policy's
// verdicts play no part, but the algorithms it does not trust do not count
// (judgement.Trust).
//
// Build collects everything once; the writers in package output
// (readiness.go, readiness_csv.go and readiness_html.go) only lay it out, so
// they always agree.
package estate

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/policyinfo"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/judge/hostanswer"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// The answers. They are the host scan's, so the words match everywhere.
const (
	Yes     = machinereport.ReadyYes
	Partly  = machinereport.ReadyPartly
	No      = machinereport.ReadyNo
	Unknown = machinereport.ReadyUnknown
	None    = machinereport.ReadyNone // a machine with no TLS, SSH or VPN software found
)

// Report is the whole readiness report.
type Report struct {
	Source   string    `json:"source"` // the results file (and site)
	Made     time.Time `json:"made"`
	Services []Item    `json:"services"`
	Machines []Item    `json:"machines"`
	Clients  []Item    `json:"clients"`

	// Images are the container images found on machines, each judged alone.
	Images []Item `json:"images"`

	// NotScanned lists targets whose latest scan failed.
	NotScanned []string `json:"not_scanned"`

	// DoNotTrust is what the policy file says not to trust, which the answers
	// follow; empty for Hordwise's own standard. Trust is the same for the
	// writers.
	DoNotTrust []policyinfo.Untrusted `json:"do_not_trust"`
	Trust      judgement.Trust        `json:"-"`

	// Policy is the one the answers follow, nil if nothing was judged.
	Policy *policyinfo.Info `json:"policy,omitempty"`

	// Answers describes the answers of their own that a machine can have,
	// in the order the reports show them.
	Answers []subject.MachineAnswer `json:"-"`

	// Proof describes those about its certificates and keys.
	Proof []subject.MachineAnswer `json:"-"`
}

// KeyEstablishment, Proof and Overall are the words of the three summary lines,
// without their reasons: "PQ with fallback", "Classical", "Ready".
func (item Item) KeyEstablishment() string { return item.Summary.KeyEstablishment.State }
func (item Item) Overall() string          { return item.Summary.Status.State }

// Proof is "" for a container image, which has no such line.
func (item Item) Proof() string { return item.Summary.Proof() }

// KeyEstablishmentReason is the reason the summary gives for KeyEstablishment.
func (item Item) KeyEstablishmentReason() string { return item.Summary.KeyEstablishment.Reason }

// ShortReasons are why a service or client has its answers, for a table of them. Where it
// has no post-quantum key establishment, the summary's reason only repeats that, so
// the reasons themselves are given ("TLS 1.3, but no ML-KEM group accepted").
func (item Item) ShortReasons() []string {
	if item.KeyEstablishmentReason() != "" && item.KeyEstablishment() != judgement.NoPQ {
		return []string{item.KeyEstablishmentReason()}
	}
	reasons := make([]string, len(item.Reasons))
	for i, reason := range item.Reasons {
		reasons[i] = reason.String()
	}
	return reasons
}

// AuthenticationReason is why PQ readiness is held back by the authentication, or "" if
// it is not. Only a policy that refuses classical certificates and keys has it so.
func (item Item) AuthenticationReason() string {
	switch {
	case item.Overall() == judgement.CertificateNotReady:
		return "The policy does not accept classical certificates and SSH keys."
	case item.Overall() == judgement.Unknown && item.KeyEstablishment() != judgement.Unknown:
		return "The certificate was not checked, and the policy requires post-quantum ones."
	}
	return ""
}

// AnswerFor is a machine's answer for a topic (machinereport.AnswerVPN), "" if it
// has none.
func (item Item) AnswerFor(id string) string { return item.Answers.Of(id) }

// Item is one server, machine or client.
type Item struct {
	Name            string `json:"name"`
	Site            string `json:"site,omitempty"`
	ProtocolName    string `json:"protocol_name,omitempty"`    // a service's or client's: "HTTPS (TLS)"
	OperatingSystem string `json:"operating_system,omitempty"` // a machine's
	Machine         string `json:"machine,omitempty"`          // the machine that a container image is on
	Answer          string `json:"answer"`                     // Yes, Partly, No, Unknown or None

	// Summary is the three lines that head the item's own report. A
	// container image has the first only, as it has no report of its own.
	Summary judgement.Summary `json:"summary"`

	// RecordID is the saved result the item was made from, "" if that has
	// none. A container image has its machine's.
	RecordID string `json:"record_id"`

	// Record is the saved result the item was made from, so that its full
	// report can follow the overview. A server that redirected, or that
	// advertised HTTP/3, has two items with one Record: inside marks the one
	// whose scan is inside the other's. A container image has none.
	Record *results.Record `json:"-"`
	inside bool

	// Answers are a machine's or an image's answers, topic by topic. Those
	// with HarvestNow make up Answer; the others (encrypted disks, the
	// machine's certificates) are shown beside it.
	Answers machinereport.Answers `json:"answers"`

	// NotChecked are the topics that the machine's scan could not look into
	// (PQReadiness.NotChecked): a VPN on Windows and macOS.
	NotChecked []string `json:"not_checked,omitempty"`

	// AskedFor is the server name that a client asked for, "" if it gave none.
	AskedFor string `json:"asked_for,omitempty"`

	// Reasons say why Answer is what it is. For a machine they are the
	// parts that are not ready (or all of them, if it is ready).
	Reasons []Line `json:"reasons"`

	// RunsOn names the machine a server or client is on, with that
	// machine's Answer and KeyEstablishment; NotLinked says why it could not be
	// told.
	RunsOn                 string `json:"runs_on,omitempty"`
	RunsOnAnswer           string `json:"runs_on_answer,omitempty"`
	RunsOnKeyEstablishment string `json:"runs_on_key_establishment,omitempty"`
	NotLinked              string `json:"not_linked,omitempty"`
	// runsOnRecord is that machine's saved result, by which its line is found
	// (Report.MachineNumber), as two machines can have one name.
	runsOnRecord *results.Record

	// CertificateLines are one line for each of the machine's own
	// certificates, with the service that uses it, and two for each SSH
	// server: its host keys and the login keys it accepts. They
	// never change Answer (a certificate's signature matters when a quantum
	// computer can break it, not for traffic recorded today).
	CertificateLines []Line `json:"certificate_lines"`

	// TPM is a machine's security chip, for information only.
	TPM string `json:"tpm,omitempty"`

	// Serves lists the servers found to run on a machine.
	Serves []string `json:"serves"`

	Checked time.Time `json:"checked"` // when it was scanned
}

// Reports gives one item for each saved result that has a full report: the
// servers, then the machines, then the clients, in the order of their lines.
// A server that redirected has two lines and one report, and a container
// image is part of its machine's.
func (r *Report) Reports() []Item {
	all := slices.Concat(r.Services, r.Machines, r.Clients)
	// A report is named after the server that was scanned, not after one whose
	// scan is inside it, whichever comes first.
	main := map[*results.Record]Item{}
	for _, item := range all {
		if _, found := main[item.Record]; !found || !item.inside {
			main[item.Record] = item
		}
	}
	seen := map[*results.Record]bool{}
	items := []Item{}
	for _, item := range all {
		if item.Record != nil && !seen[item.Record] {
			seen[item.Record] = true
			items = append(items, main[item.Record])
		}
	}
	return items
}

// The words of the key exchange and overall lines, worst first, which is how
// the reports list and count them. A server or client has one of
// KeyEstablishmentWords, and a machine or container image one of MachineWords;
// AllKeyEstablishmentWords is the two together, for sorting and filtering.
var (
	KeyEstablishmentWords    = []string{judgement.NoPQ, judgement.EncryptionOptional, judgement.ClassicalPreferred, judgement.Unknown, judgement.PQWithFallback, judgement.PQOnly, judgement.NotApplicable}
	MachineWords             = []string{judgement.NoPQ, judgement.PQInSome, judgement.Unknown, judgement.PQInAll, judgement.NoneFound}
	AllKeyEstablishmentWords = []string{judgement.NoPQ, judgement.EncryptionOptional, judgement.ClassicalPreferred, judgement.PQInSome, judgement.Unknown,
		judgement.PQWithFallback, judgement.PQInAll, judgement.PQOnly, judgement.NotApplicable, judgement.NoneFound}
	OverallWords = []string{judgement.KeyEstablishmentNotReady, judgement.Unknown, judgement.CertificateNotReady, judgement.Ready, judgement.NotApplicable, judgement.NoneFound}
)

// rareWords are the answers of few items: NoneFound of a machine or a container image, and
// NotApplicable of a service.
var rareWords = []string{judgement.NoneFound, judgement.NotApplicable}

// WordsFor leaves a rare word out of the words if no item has it.
func WordsFor(items []Item, words []string, word func(Item) string) []string {
	return slices.DeleteFunc(slices.Clone(words), func(listed string) bool {
		return slices.Contains(rareWords, listed) && !slices.ContainsFunc(items, func(item Item) bool { return word(item) == listed })
	})
}

// CountWords counts the items with each of the words (KeyEstablishmentWords or
// OverallWords), in their order. word picks the item's one.
func CountWords(items []Item, words []string, word func(Item) string) []int {
	counts := make([]int, len(words))
	for _, item := range items {
		if i := slices.Index(words, word(item)); i >= 0 {
			counts[i]++
		}
	}
	return counts
}

// KeyEstablishmentOf and OverallOf are CountWords' ways of picking a word.
func KeyEstablishmentOf(item Item) string { return item.KeyEstablishment() }
func OverallOf(item Item) string          { return item.Overall() }

// NoSoftware counts the machines with no TLS, SSH or VPN software found, or the
// container images with no TLS or SSH software: they are judged on those alone.
func NoSoftware(items []Item) int {
	count := 0
	for _, item := range items {
		if item.Answer == None {
			count++
		}
	}
	return count
}

// trustOf is what the records were judged with, which is the same for all:
// one policy judges them (package judge).
func trustOf(servers, clients, hosts []results.Record) judgement.Trust {
	for _, record := range slices.Concat(servers, clients, hosts) {
		switch {
		case record.Service != nil:
			return record.Service.Trust
		case record.Client != nil:
			return record.Client.Trust
		case record.Machine != nil:
			return record.Machine.Trust
		}
	}
	return judgement.Trust{}
}

// policyOf is the policy that judged the records, for the same reason. A record
// that was not judged has none.
func policyOf(servers, clients, hosts []results.Record) *policyinfo.Info {
	for _, record := range slices.Concat(servers, clients, hosts) {
		switch {
		case record.Service != nil && record.Service.Verdicts != nil:
			return record.Service.Verdicts.Policy
		case record.Client != nil && record.Client.Verdicts != nil:
			return record.Client.Verdicts.Policy
		case record.Machine != nil && record.Machine.Verdicts != nil:
			return record.Machine.Verdicts.Policy
		}
	}
	return nil
}

// Build makes the report from the newest records (results.Latest).
func Build(subjects subject.Set, servers, clients, hosts []results.Record, failed []string, source string) *Report {
	report := &Report{
		Source:     source,
		Made:       time.Now().UTC().Truncate(time.Second),
		Services:   []Item{},
		Machines:   []Item{},
		Clients:    []Item{},
		Images:     []Item{},
		NotScanned: append([]string{}, failed...),
		Answers:    subjects.MachineAnswers(),
		Proof:      subjects.ProofAnswers(),
	}

	report.Trust = trustOf(servers, clients, hosts)
	report.Policy = policyOf(servers, clients, hosts)
	report.DoNotTrust = report.Trust.DoNotTrust()

	// The machines first, so servers can be linked to them.
	machines := map[string]*Item{} // by results.HostKey
	for _, record := range hosts {
		item := machineItem(subjects, report.Answers, record)
		saved := record
		item.Record, item.RecordID = &saved, record.RecordID
		machines[results.HostKey(record)] = &item
	}

	// link fills in which machine a server or client is on.
	link := func(item *Item, record results.Record, address string, local, isServer bool) {
		match := results.MatchHost(record, address, local, hosts)
		item.NotLinked = match.Why
		if match.Host == nil {
			return
		}
		machine := machines[results.HostKey(*match.Host)]
		item.RunsOn, item.RunsOnAnswer, item.RunsOnKeyEstablishment = machine.Name, machine.Answer, machine.KeyEstablishment()
		item.runsOnRecord = machine.Record
		if isServer {
			machine.Serves = append(machine.Serves, item.Name)
		}
	}

	alone, advertised := quicScans(servers)
	for _, record := range servers {
		// A server that redirected to another (--follow-redirects) has the
		// other's scan inside its report, and a web server that of the HTTP/3
		// (QUIC) service it advertises. Each gets its own line, so the
		// readiness report shows which of them needs work.
		saved := record
		add := func(name string, server *netreport.Service) {
			item := serverItem(subjects, server)
			item.Name, item.Site, item.Checked, item.Record, item.RecordID = name, record.Site, record.SavedAt, &saved, record.RecordID
			item.inside = server != record.Service
			target := server.Target
			local := results.IsLocal(target.Host) || results.IsLocal(target.IPAddress)
			link(&item, record, target.IPAddress, local, true)
			report.Services = append(report.Services, item)
		}
		if advertised[results.ServerKey(record)].After(record.SavedAt) {
			continue // scanned again since, with the web server that advertises it
		}
		name := results.ServerLabel(record)
		for server := record.Service; server != nil; server = server.RedirectScan {
			add(name, server)
			holder := record
			holder.Service = server
			if quic, found := results.HTTP3Record(holder); found {
				if at, both := alone[results.ServerKey(quic)]; !both || record.SavedAt.After(at) {
					add(results.ServerLabel(quic), quic.Service)
				}
			}
			if next := server.RedirectScan; next != nil {
				name = results.HostAndPort(next.Target) + " (redirected from " + results.ServerLabel(record) + ")"
			}
		}
	}

	for _, record := range clients {
		item := clientItem(subjects, record.Client)
		saved := record
		item.Name, item.Site, item.Checked, item.Record, item.RecordID = results.ClientLabel(record), record.Site, record.SavedAt, &saved, record.RecordID
		address := record.Client.Client.IPAddress
		link(&item, record, address, results.IsLocal(address), false)
		report.Clients = append(report.Clients, item)
	}

	for _, record := range hosts {
		slices.SortStableFunc(machines[results.HostKey(record)].Serves, wording.CompareNames)
		report.Machines = append(report.Machines, *machines[results.HostKey(record)])
	}

	for _, record := range hosts {
		for _, image := range imageItems(record) {
			image.runsOnRecord = machines[results.HostKey(record)].Record
			report.Images = append(report.Images, image)
		}
	}

	worstFirst(report.Images)
	worstFirst(report.Services)
	worstFirst(report.Machines)
	worstFirst(report.Clients)
	return report
}

// MachineNumber is the place in Machines, counted from 1, of the machine that a service,
// client or container image is on, or 0 if that is not known.
func (r *Report) MachineNumber(item Item) int {
	if item.runsOnRecord == nil {
		return 0
	}
	return 1 + slices.IndexFunc(r.Machines, func(machine Item) bool { return machine.Record == item.runsOnRecord })
}

// worstFirst sorts by key exchange, then overall (in the order of
// AllKeyEstablishmentWords and OverallWords), then by name, with the numbers in it as numbers.
func worstFirst(items []Item) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if x, y := slices.Index(AllKeyEstablishmentWords, a.KeyEstablishment()), slices.Index(AllKeyEstablishmentWords, b.KeyEstablishment()); x != y {
			return x < y
		}
		if x, y := slices.Index(OverallWords, a.Overall()), slices.Index(OverallWords, b.Overall()); x != y {
			return x < y
		}
		return wording.CompareNames(a.Name, b.Name) < 0
	})
}

// quicScans gives, for each QUIC service in the records (by results.ServerKey),
// when it was last scanned: alone, and as the HTTP/3 service that a web server
// advertises. A list made by nmap-to-list can lead to both. They are one
// service, so the newest gets the line, or the one scanned alone if they are of
// the same time.
func quicScans(servers []results.Record) (alone, advertised map[string]time.Time) {
	alone, advertised = map[string]time.Time{}, map[string]time.Time{}
	note := func(newest map[string]time.Time, record results.Record) {
		key := results.ServerKey(record)
		if at, found := newest[key]; !found || record.SavedAt.After(at) {
			newest[key] = record.SavedAt
		}
	}
	for _, record := range servers {
		if record.Service.Protocol == netreport.ProtocolQUIC {
			note(alone, record)
		}
		for holder := record; holder.Service != nil; holder.Service = holder.Service.RedirectScan {
			if quic, found := results.HTTP3Record(holder); found {
				note(advertised, quic)
			}
		}
	}
	return alone, advertised
}

// serverItem answers for one service of a server.
func serverItem(subjects subject.Set, server *netreport.Service) Item {
	item := Item{ProtocolName: server.ProtocolName, Summary: subjects.ServerSummary(server)}
	item.Answer, item.Reasons = serverAnswer(subjects, server)
	return item
}

// serverAnswer says whether one server report's key exchange is ready, and
// why.
func serverAnswer(subjects subject.Set, server *netreport.Service) (string, []Line) {
	// The protocols that are subjects answer for themselves.
	for _, s := range subjects.Servers {
		if s.Present(server) {
			answer := s.Readiness(server)
			if len(answer.Reasons) > 0 {
				return answer.Answer, plainLines(answer.Reasons...)
			}
			return answer.Answer, plainLines(answer.Why)
		}
	}
	return Unknown, plainLines("the report has no results")
}

// imageName turns a scan's name for an image, "Podman image nginx:alpine", into one for
// a list of images: "nginx:alpine (Podman)".
func imageName(name string) string {
	if engine, image, found := strings.Cut(name, " image "); found {
		return image + " (" + engine + ")"
	}
	return name
}

// imageItems are the container images found on one machine.
func imageItems(record results.Record) []Item {
	items := []Item{}
	for _, image := range record.Machine.PQReadiness.Images {
		answer := combine(image.Answers.Of(machinereport.AnswerTLS), image.Answers.Of(machinereport.AnswerSSH))
		item := Item{Name: imageName(image.Name), Site: record.Site, Machine: results.HostLabel(record),
			Answers: image.Answers, Answer: answer, Summary: judgement.Summary{KeyEstablishment: judgement.Line{State: hostanswer.Word(answer)}}, RecordID: record.RecordID,
			Reasons: []Line{}, Checked: record.SavedAt}
		for _, part := range machinereport.GroupParts(image.Parts) {
			if item.Answer == Yes || part.PostQuantum != Yes {
				item.Reasons = append(item.Reasons, reasonLine(part, ""))
			}
		}
		item.Reasons = joinSame(item.Reasons)
		items = append(items, item)
	}
	return items
}

// machineItem turns a host scan's own readiness summary into an item.
func machineItem(subjects subject.Set, answers []subject.MachineAnswer, record results.Record) Item {
	machine := record.Machine.Machine
	item := Item{
		Name:            results.HostLabel(record),
		Site:            record.Site,
		OperatingSystem: machine.OSName,
		Checked:         record.SavedAt,
		Reasons:         []Line{},
	}
	if chip := record.Machine.TPM; chip != nil {
		item.TPM = chip.String()
	}
	readiness := record.Machine.PQReadiness
	item.Summary = hostanswer.Summarise(subjects, record.Machine.Trust, readiness)
	item.Answers, item.NotChecked = readiness.Answers, readiness.NotChecked
	counted := []string{}
	for _, own := range subjects.HarvestNowAnswers() {
		counted = append(counted, readiness.Answer(own.Protocol))
	}
	beside := map[string]bool{} // answers shown but not counted
	for _, own := range answers {
		if !own.HarvestNow {
			beside[own.Protocol] = true
		}
	}
	item.Answer = combine(counted...)

	// What is in use first, listening before the rest; unused finds last.
	rank := map[string]int{machinereport.UseListening: 0, machinereport.UseRunning: 1, machinereport.UseLinked: 2, machinereport.UseSetToStart: 2, "": 3, machinereport.UseNotSeen: 4, machinereport.UseSwitchedOff: 5}
	parts := slices.Clone(readiness.Parts)
	sort.SliceStable(parts, func(i, j int) bool { return rank[parts[i].Use] < rank[parts[j].Use] })

	proof := map[string]bool{} // certificates and SSH keys, listed on their own
	for _, own := range subjects.ProofAnswers() {
		proof[own.Protocol] = true
	}
	for _, part := range parts {
		if proof[part.Protocol] {
			item.CertificateLines = append(item.CertificateLines, certificateLine(record.Machine.Running, part))
		}
	}
	// A setting that a service's reason names is not listed again by itself.
	named := map[string]bool{}
	for _, part := range parts {
		for _, cause := range part.Causes {
			named[cause.Item] = true
		}
	}
	for _, part := range machinereport.GroupParts(parts) {
		if proof[part.Protocol] || part.Kind == machinereport.KindSetting && named[part.Item] {
			continue
		}
		if (item.Answer == Yes && !beside[part.Protocol]) || part.PostQuantum != Yes {
			item.Reasons = append(item.Reasons, reasonLine(part, partUse(record.Machine.Running, part.PQPart)))
		}
	}
	item.Reasons = joinSame(item.Reasons)
	return item
}

// partUse says what uses a part, "" if that is not known. A service or a
// program is only said to be running, as it is named already.
func partUse(running *machinereport.RunningPrograms, part machinereport.PQPart) string {
	switch part.Use {
	case machinereport.UseListening, machinereport.UseRunning:
		if part.Kind == machinereport.KindService {
			return "running" // its name has the port
		}
		use := "used by " + part.UsedByPrograms()
		if part.Kind == machinereport.KindProgram {
			use = "running"
		}
		if ports := part.ListeningOn(); ports != "" {
			use += ", listening on " + ports
		}
		return use
	case machinereport.UseLinked:
		link := " link to it"
		if len(part.Programs) == 1 {
			link = " links to it"
		}
		return running.NoUser() + ", but " + part.UsedByPrograms() + link
	case machinereport.UseSetToStart, machinereport.UseSwitchedOff:
		return running.IdleServer(part.Use)
	case machinereport.UseNotSeen:
		return "on disk, " + running.Idle()
	}
	return ""
}

// certificateLine is the line of one part: what it is, what uses it, and the
// answer for its key and chain.
func certificateLine(running *machinereport.RunningPrograms, part machinereport.PQPart) Line {
	use := certificateUse(running, part)
	text := part.Title()
	if use != "" {
		text += " (" + use + ")"
	}
	return Line{Text: text + ": " + certificateWord(part.PostQuantum) + " (" + part.Why + ")", Paths: pathLine(part, "")}
}

// certificateUse says what uses a certificate: "used by Apache and nginx, which
// are running; named by Postfix, which is not running". Where the scan could not
// tell what runs, it is only "named by" them.
func certificateUse(running *machinereport.RunningPrograms, part machinereport.PQPart) string {
	active, idle := []string{}, part.NotRunning
	for _, name := range part.Programs {
		if !slices.Contains(idle, name) {
			active = append(active, name)
		}
	}
	uses := []string{}
	switch part.Use {
	case machinereport.UseSetToStart, machinereport.UseSwitchedOff:
		return running.IdleServer(part.Use)
	case machinereport.UseListening, machinereport.UseRunning:
		if len(active) > 0 {
			uses = append(uses, "used by "+wording.List(active)+", which "+wording.Are(len(active))+" running")
		}
	case machinereport.UseNotSeen:
		idle = part.Programs
	default:
		if len(active) > 0 {
			uses = append(uses, "named by "+wording.List(active))
		}
	}
	if len(idle) > 0 {
		verb := wording.Are(len(idle)) // "is not running"
		if running != nil && !running.Complete {
			verb = wording.Were(len(idle)) // "was not seen running"
		}
		uses = append(uses, "named by "+wording.List(idle)+", which "+verb+" "+running.Idle())
	}
	return strings.Join(uses, "; ")
}

// certificateWord is a certificate's answer in words that need no question.
func certificateWord(answer string) string {
	switch answer {
	case Yes:
		return "post-quantum"
	case No:
		return "not post-quantum"
	case Partly:
		return "partly post-quantum"
	}
	return answer // unknown
}

// combine makes one answer from a machine's TLS and SSH answers and those
// like VPN's that count with them (an image has TLS and SSH only). An empty answer, or "none", counts for
// nothing.
func combine(answers ...string) string {
	has := func(answer string) bool { return slices.Contains(answers, answer) }
	switch {
	case has(Partly) || (has(Yes) && has(No)):
		return Partly
	case has(No):
		return No
	case has(Unknown):
		return Unknown
	case has(Yes):
		return Yes
	}
	return None
}
