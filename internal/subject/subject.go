package subject

import (
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/trustreport"
)

// Server is a network protocol, one part of a server's report
// (netreport.Service), for example PPTP.
//
// A subject answers for its own part only: Present says whether the report
// holds it, and every other method is called only when it does. The
// callers go through the list of subjects in report order, so the order of
// that list is the order of the sections in a report.
type Server interface {
	// Name is the subject's short name: the key of its verdicts in the
	// JSON report ("pptp"), and what Verdicts.Of looks it up by. It never
	// changes, since saved results use it.
	Name() string

	// Present says whether the report holds this subject's part.
	Present(report *netreport.Service) bool

	// Judge records the policy's verdicts on the subject's part of the
	// report, using c to classify and f to record. It never changes the
	// report: the facts stay as the scan found them.
	Judge(report *netreport.Service, c Classifier, f ServerFindings)

	// Summary gives the two lines at the top of a report: whether traffic
	// recorded now is safe from a quantum computer later, and whether the
	// server is ready.
	Summary(report *netreport.Service) Summary

	// Readiness is the answer for the readiness report (hordwise report): ready or
	// not, and why.
	Readiness(report *netreport.Service) Answer

	// Draw writes the subject's sections of the report. v is the
	// subject's own verdicts, from Judge (never nil); all gives those of
	// every subject by name, for a subject that draws another's part of
	// the report inside its own (VNC draws its TLS report).
	Draw(report *netreport.Service, v *judgement.Report, all Verdicts, d Drawing)

	// AddToCBOM adds the subject's components to the CBOM.
	AddToCBOM(report *netreport.Service, b CBOM)
}

// Verdicts gives the judgement of each subject of a server's report.
// judgement.Verdicts is one.
type Verdicts interface {
	// Of gives the judgement of the subject with this name, or an empty
	// one if it was not judged.
	Of(name string) *judgement.Report
}

// Embedding is a Server subject that draws and adds to the CBOM the parts
// of other subjects inside its own sections: VNC, whose summary and
// findings cover its TLS report, draws that report itself. Embeds gives
// the names of those subjects. They are still judged, and still answer for
// the summary and readiness when they come first; only their own Draw and
// AddToCBOM are not called (see list.Standalone).
type Embedding interface {
	Embeds() []string
}

// Certificated is a Server subject that holds certificates, for the
// environment-wide CBOM and the readiness report's certificate lists.
type Certificated interface {
	// Certificates are the certificates in the subject's part of the
	// report, not those of the reports nested in it (a redirect's).
	Certificates(report *netreport.Service) []tlsreport.CertificateReport
}

// Conditional is a Server subject that is present in a report without
// always having something to judge (SQL Server's second TLS report is not
// always there). The policy records a verdict for it only when Judges says
// so, so a report without the part has no empty verdict for it.
type Conditional interface {
	Judges(report *netreport.Service) bool
}

// Ranked is a Server subject whose findings are listed best first, in an
// order its scanner knows (the order of the names it gives), whatever
// order the server sent them in. The policy asks for it before it calls
// Judge; a subject without it keeps the order its findings were made in.
type Ranked interface {
	BestFirst() []string
}

// ServerOrdered is a Ranked subject whose server may have an order of its own. The names
// it gives go before those of BestFirst, for the findings to follow the report's tables.
type ServerOrdered interface {
	ServerOrder(report *netreport.Service) []string
}

// OwnProtocol is a Server subject that is a protocol of its own, with rules of its own in the
// policy file. One that is only a part of another's report would not have it. How a server of
// the protocol is found and scanned is for the scanner to know (package scan/protocol).
type OwnProtocol interface {
	// Protocol is the name in the report's Protocol field ("pptp"), and the name the
	// policy file uses for it.
	Protocol() string

	// AlgorithmNames are the names the policy file may give rules for.
	AlgorithmNames() []string
}

// Client is a protocol hordwise reads from a client that connects in
// listening mode (netreport.Client), for example SSH. It is the client's
// counterpart of Server, with the same names for the same things: a
// subject has a Server and a Client when it has both sides.
//
// The callers go through the list of clients in report order. A client
// report holds one of them, or none when the client could not be read.
type Client interface {
	// Name is the subject's short name: the key of its verdicts in the
	// JSON report ("ssh"). It is the same as the server subject's.
	Name() string

	// Present says whether the report holds this subject's part.
	Present(report *netreport.Client) bool

	// Judge records the policy's verdicts on the client's offer, as
	// Server.Judge does.
	Judge(report *netreport.Client, c Classifier, f Findings)

	// Summary gives the two lines at the top of the report: whether
	// traffic recorded now is safe from a quantum computer later, and
	// whether the client is ready.
	Summary(report *netreport.Client) Summary

	// Readiness is the answer for the readiness report (hordwise report): whether
	// the client offers post-quantum key exchange, and why.
	Readiness(report *netreport.Client) Answer

	// Draw writes the subject's sections of the report. v is the
	// subject's own verdicts, from Judge (never nil).
	Draw(report *netreport.Client, v *judgement.Report, d Drawing)

	// AddToCBOM adds the subject's components to the CBOM, and describes
	// the client (see CBOM.DescribeClient).
	AddToCBOM(report *netreport.Client, b CBOM)
}

// MachineAnswer describes an answer of its own that a host subject gives
// about a machine, beside TLS and SSH: the VPN settings', for example. The
// reports show every such answer without knowing which subjects there are.
type MachineAnswer struct {
	// Protocol is what the answer's readiness parts carry ("VPN"). It is
	// kept in saved results, so it never changes.
	Protocol string

	// Label is what the reports call it ("Data at rest").
	Label string

	// HarvestNow is true if the answer is about traffic that can be
	// recorded today and read later. Such an answer counts in the machine's
	// overall answer, beside TLS and SSH.
	HarvestNow bool

	// Proof is true for an answer about what proves who the machine, or
	// someone using it, is: its certificates and SSH keys. Such answers make up
	// a line of their own in the summary, and never count in the key exchange.
	Proof bool

	// FromStacks is true for an answer whose parts come from the libraries,
	// programs and packages found (see Stacked), which several subjects
	// give, not from one subject's Readiness: TLS and SSH. Such an answer is
	// worked out with the stacks, its parts that were not seen in use are
	// left out when the scan saw every running program (so an old library
	// nothing runs does not spoil it), and the reports show it in a place of
	// their own, not among MachineAnswers.
	FromStacks bool
}

// With is the answer as a machine's readiness holds it, given its value.
func (a MachineAnswer) With(value string) machinereport.TopicAnswer {
	return machinereport.TopicAnswer{ID: a.Protocol, Label: a.Label, Answer: value, HarvestNow: a.HarvestNow}
}

// Host is one section of the machine's host report (machinereport.Report),
// for example the VPN settings.
type Host interface {
	// Name is the subject's short name ("vpn").
	Name() string

	// Present says whether the report holds this subject's part.
	Present(report *machinereport.Report) bool

	// Judge records the policy's verdicts, as Server.Judge does.
	Judge(report *machinereport.Report, c Classifier, f HostFindings)

	// Readiness gives the subject's parts of the machine's post-quantum
	// readiness: one for each thing that is or is not ready. Every part
	// carries the Protocol of the subject's ReadinessAnswer.
	Readiness(report *machinereport.Report) []machinereport.PQPart

	// ReadinessAnswer describes the answer of the machine's summary that
	// the parts make up ("VPN"). It is the zero value for a subject with no
	// answer of its own: one whose parts belong to an answer worked out
	// with the libraries' (see Stacked), which then returns no parts from
	// Readiness.
	ReadinessAnswer() MachineAnswer

	// Draw writes the subject's section of the host report. v is the
	// machine's verdicts (never nil), r its readiness (may be nil).
	Draw(report *machinereport.Report, v *judgement.Report, r *machinereport.PQReadiness, d Drawing)

	// AddToCBOM adds the subject's components to the CBOM.
	AddToCBOM(report *machinereport.Report, b CBOM)
}

// Answer is a readiness answer with its reason, for a server. The values
// are those of the readiness report.
type Answer struct {
	// Answer is machinereport.ReadyYes, ReadyNo, ReadyUnknown or ReadyPartly.
	Answer string
	Why    string

	// Service, if not empty, is the readable name of what was scanned, in
	// place of the one the report has ("SSH OpenSSH_9.6": a client's own
	// banner).
	Service string

	// Reasons are several reasons, in place of Why, for a server that
	// answers in more than one way (SQL Server's two ways of starting
	// TLS). Leave it nil for one reason.
	Reasons []string
}

// Summary is the lines at the top of a report (see package judgement, which
// has the words each may hold).
type Summary = judgement.Summary

// Section is the topic of the host report that a subject's part is drawn
// in. Everything about one topic is in one section: a reader looking for
// "everything about SSH" finds it in one place, whichever subject found it.
// The sections follow the topics of the report's summary (TLS, SSH, VPN,
// certificates), and are drawn in the order of these constants.
type Section int

const (
	// SectionTLS holds the TLS software, its settings and the crypto policy's
	// TLS lists.
	SectionTLS Section = iota
	// SectionSSH holds the SSH software, its settings and the crypto policy's
	// SSH lists.
	SectionSSH
	// SectionVPN holds the VPN connections and tunnels.
	SectionVPN
	// SectionPlatforms holds what is particular to a runtime or an operating
	// system's cryptography (Java, the .NET Framework, Windows), whatever
	// protocol its programs speak. It is where a subject goes that does not say.
	SectionPlatforms
	// SectionCertificates holds the trust stores, certificates, keys and
	// signing keys.
	SectionCertificates
	// SectionDiskBoot holds disk encryption, secure boot and kernel module
	// signing.
	SectionDiskBoot
)

// Sections lists every section in the order they are drawn.
var Sections = []Section{SectionTLS, SectionSSH, SectionVPN, SectionPlatforms, SectionCertificates, SectionDiskBoot}

// Sectioned is implemented by a host subject, or a finder that is Drawn,
// whose part of the report is not in SectionPlatforms.
type Sectioned interface{ Section() Section }

// Split is implemented by a host subject whose findings belong to more than
// one section (the crypto policy's TLS and SSH lists). The report asks it to
// draw once for each section it names, with DrawIn instead of Draw.
type Split interface {
	Sections() []Section
	// DrawIn draws the part of the subject that belongs in the section.
	DrawIn(section Section, report *machinereport.Report, v *judgement.Report, r *machinereport.PQReadiness, d Drawing)
}

// SectionsOf says which sections a subject (or finder) is drawn in.
func SectionsOf(h any) []Section {
	if split, ok := h.(Split); ok {
		return split.Sections()
	}
	if sectioned, ok := h.(Sectioned); ok {
		return []Section{sectioned.Section()}
	}
	return []Section{SectionPlatforms}
}

// Place is where a host subject's section is drawn in the text report,
// among the subjects of the same Section.
type Place int

const (
	// PlaceUsual is after the SSH clients: where the sections of subjects
	// are drawn unless they say otherwise.
	PlaceUsual Place = iota
	// PlaceEarly is where the report first lists what the machine holds,
	// before the package list.
	PlaceEarly
	// PlaceConfigs is where the OpenSSL configurations are, after the usual
	// sections.
	PlaceConfigs
	// PlaceAfterConfigs is after the OpenSSL configurations, where the trust
	// stores are.
	PlaceAfterConfigs
	// PlaceLate is after the certificate and key files, where the signing
	// keys and the Java installations are.
	PlaceLate
	// PlaceFinal is after all of those, just before the report's findings
	// that no section showed: where Windows' installed programs are.
	PlaceFinal
)

// Placed is implemented by a host subject, or a finder that is Drawn, whose
// section is not drawn in the usual place. The order of the sections in the
// report is not the order of the lists. The list of host subjects has the
// order of judging and of the readiness parts, where the machine's
// certificates follow every other subject. (The order of collecting is worked
// out from what each subject needs: see Needing.) Sections of the same place
// are drawn in the order of the lists.
type Placed interface{ Place() Place }

// PlaceOf says where a subject's (or finder's) section is drawn.
func PlaceOf(h any) Place {
	if placed, ok := h.(Placed); ok {
		return placed.Place()
	}
	return PlaceUsual
}

// Described is implemented by a host subject, or a finder, that adds properties to the
// machine's own component in the CBOM (the facts about the machine that
// the CBOM has no field for), where the subject has no component of its own.
type Described interface {
	// MachineProperties gives them; for a subject it is called only if the
	// subject is Present, for a finder always.
	MachineProperties(report *machinereport.Report) []Property
}

// Concluding is a host subject whose readiness parts depend on other parts:
// it is given those gathered so far (the libraries', with their use) and
// returns its own.
type Concluding interface {
	Conclude(report *machinereport.Report, parts []machinereport.PQPart) []machinereport.PQPart
}

// Showing is implemented by a host subject, or a finder, that shows each of
// its findings with the verdict in its own section (a row's COMPLIANCE
// column, a key, a root). The report's list of other non-compliant findings
// leaves those out, as they would only be said twice.
type Showing interface {
	// Shown says how the findings' names begin, or contain, as the
	// subject's Judge writes them.
	Shown() Shown
}

// Shown is how a subject's findings are named: each finding starts with one
// of Starts or contains one of Contains.
type Shown struct {
	Starts, Contains []string
}

// Stacked is implemented by a host subject, or a finder, whose readiness
// parts are TLS, SSH or VPN software, such as an SSH client, a Go program or
// strongSwan. The machine's answers are worked out from every such part
// together (the libraries' too), after looking at which were in use, so
// these parts are gathered with theirs instead of being added later by
// Readiness. A Stacked host subject returns no parts from Readiness. Its
// ReadinessAnswer is the zero MachineAnswer if the protocol is TLS or SSH,
// whose answers stackanswers declares; a subject that is the one source of
// its protocol (VPN) declares the answer itself.
type Stacked interface {
	// Stacks gives the parts, each with the topic (machinereport.AnswerTLS or AnswerSSH) it
	// counts towards. It is asked whether or not the subject is Present:
	// the SSH server gives a part from the crypto policy or its package
	// when its settings file was not found.
	Stacks(report *machinereport.Report) []StackPart
}

// Answering is a host subject, or a finder, whose report entries carry values
// that are worked out from their facts: a certificate's post-quantum answer,
// what a library can do. Records hold the facts without them (such fields
// have the JSON name "-"), so the readiness assessment has the subject work
// them out before anything else, after a scan and again when a record is
// read. It must give the same values however often it is called.
type Answering interface {
	AnswerEntries(report *machinereport.Report)
}

// Able is an Answering finder or host subject whose entries are software:
// it lists what AnswerEntries worked out about each, for the JSON report's
// "judged" block.
type Able interface {
	Abilities(report *machinereport.Report) []machinereport.Ability
}

// StackPart is a readiness part, and the file whose use means the part is in
// use (see the machine's "IN USE BY" column). A part with no File is a
// setting, which always counts.
type StackPart struct {
	machinereport.PQPart
	// File is the file whose use by a running program means the part is
	// used; Folder says any file in it counts (a Java installation).
	File   string
	Folder bool

	// Idle is the part's use if no program was seen using the file, "" for
	// machinereport.UseNotSeen. IdleNotKnown leaves the use not known, so that the
	// part counts.
	Idle string
}

// IdleNotKnown is for StackPart.Idle.
const IdleNotKnown = "not known"

// Settings makes stack parts of parts that have no file to watch.
func Settings(parts []machinereport.PQPart) []StackPart {
	stack := make([]StackPart, 0, len(parts))
	for _, part := range parts {
		stack = append(stack, StackPart{PQPart: part})
	}
	return stack
}

// OfKind says what kind of software the parts are, where that is not a
// library (machinereport.KindProgram, KindRuntime or KindSetting): the host
// report has a table for each kind.
func OfKind(kind string, parts []StackPart) []StackPart {
	for i := range parts {
		parts[i].Kind = kind
	}
	return parts
}

// HostFindings is Findings for the host report. It can also add a finding
// about an item as a whole, named as the report names it ("OpenSSH client
// 10.0 (/etc/ssh/ssh_config)"), which is not "category: name".
type HostFindings interface {
	Findings

	// NoteItem is Note for an item named in full.
	NoteItem(item string, verdict judgement.Verdict)

	// NotePlaces is NoteItem for something found in several places (files, stores), which
	// the report lists under the finding.
	NotePlaces(item string, places []string, verdict judgement.Verdict)

	// NoteAbout adds a problem with an item (a setting it allows, a key it
	// trusts) under the item's line, which the findings list once however
	// many problems it has.
	NoteAbout(item, problem string, verdict judgement.Verdict)
}

// Finder is a kind of thing the disk search finds in a file: a program, an
// archive. Unlike a Host subject it has no section of its own: what it
// finds is an item in the machine's shared inventory (the TLS AND SSH
// SOFTWARE table), and the stages of the scan that walk the inventory ask
// each finder in turn, so none of them names a kind. The optional
// interfaces below are for the stages a kind takes part in.
//
// A finder works from the report alone. What reads for it is a collector, as for a
// host subject: it finds the kind on the disk (Recogniser or Searcher), and tells the
// scan which files are its own. Some finders still do both; no new one should.
type Finder interface {
	// Name is the finder's short name ("go_program").
	Name() string

	// Present says whether the report holds any of the kind.
	Present(report *machinereport.Report) bool

	// Judge classifies what was found, as Host.Judge does.
	Judge(report *machinereport.Report, c Classifier, f HostFindings)

	// AddToCBOM adds a component for each item of the kind.
	AddToCBOM(report *machinereport.Report, b CBOM)
}

// Drawn is implemented by a finder that has a section of its own in the host
// report (the Java installations, the OpenSSL configurations). It is drawn
// whether or not the finder is Present, in its place among the subjects'
// sections (Placed; the last place if it says nothing), so a section can say
// that nothing was found.
type Drawn interface {
	Draw(report *machinereport.Report, v *judgement.Report, r *machinereport.PQReadiness, d Drawing)
}

// Tabled is implemented by a finder or host subject with something to say in
// the software tables, beyond the rows its readiness parts make.
type Tabled interface {
	Rows(report *machinereport.Report, v *judgement.Report, d Drawing) TableRows
}

// TableRows is what a subject adds to the software tables. Each field may be
// left empty.
type TableRows struct {
	// Compliance is the COMPLIANCE cell of each item's row, by its path.
	Compliance map[string]string

	// RowCompliance is the same by RowKey, for rows that have no path of their
	// own (a listening service).
	RowCompliance map[string]string

	// Explained says where the reasons for a row's verdict are, by RowKey: the name that
	// Drawing.Finding is given for the finding that has them. A web page links the verdict
	// to it, and the other formats, whose findings have no numbers, say so under the table.
	Explained map[string]string

	// Reasons are sentences to add to a row's REASON cell, by RowKey, for
	// what the policy finds (the readiness parts, which the reasons come
	// from, do not depend on the policy).
	Reasons map[string]string

	// Findings are the names of the findings that the rows show already, so
	// that the list of other findings leaves them out.
	Findings []string

	// NotFromPackage are the paths of the items that no package owns
	// (installed by hand or by other software). The PATH column marks them.
	NotFromPackage []string

	// Extra are rows that are not parts of the answer.
	Extra []ExtraRow

	// Others are rows for the table of other cryptography libraries. The
	// report leaves out those whose path has a row in the main tables.
	Others []OtherLibrary
}

// ExtraRow is a row of a software table that is not a part of the answer:
// something read and found to hold nothing back, shown so that a reader
// can see it was looked at. It is not counted in the table's "N of M
// ready", and the answers at the top of the report ignore it.
type ExtraRow struct {
	// Name is the row's NAME cell, Kind its table (machinereport.KindSetting
	// ...), Reason what was seen and Path the file.
	Name, Kind, Reason, Path string

	// Line is the line of the file the row is about, 0 for none.
	Line int

	// Item says which of the file's rows it is, as machinereport.PQPart.Item.
	Item string

	// Ready, if not "", is a readiness answer the row shows
	// (machinereport.ReadyYes...) because it is another row's: a Java program
	// has the answer of the Java it runs on. The row is still not counted.
	// Use is its IN USE BY cell. Both are for such rows; a setting has
	// neither.
	Ready, Use string

	// Only says that the row is a setting that allows post-quantum key exchange and
	// nothing else. The row says so in place of "no effect seen".
	Only bool
}

// RowKey names a row of the software tables by what it is, its file and, where
// one file has several such rows (a configuration file's settings), which of
// them it is (machinereport.PQPart.Item).
func RowKey(what, path, item string) string { return what + "\x1f" + path + "\x1f" + item }

// Replacing is implemented by a finder that knows TLS or SSH libraries by
// their file names, so that the scan can report an old copy that programs
// still run after its file was replaced on disk.
type Replacing interface {
	// ReplacedStack says which library the file name is, and whether it
	// counts for machinereport.AnswerTLS or AnswerSSH; ok is false for any other file.
	ReplacedStack(fileName string) (name, protocol string, ok bool)
}

// Referring is implemented by a finder or host subject with CBOM components
// that a machine depends on. The CBOM of many machines needs to know which
// those are, to link each machine to its own.
type Referring interface {
	MachineRefs() []MachineRef
}

// MachineRef is one kind of component a machine depends on.
type MachineRef struct {
	// Prefix is how the components' references start ("library:").
	Prefix string

	// PerMachine is true if the same file can differ between machines (a
	// Java installation's settings), so each machine needs a component of
	// its own instead of sharing one.
	PerMachine bool
}

// Rooting is implemented by a host subject that knows which root
// certificates a machine trusts. The CBOM of many machines uses them to link
// a server's certificate chain to the machines that trust its root.
type Rooting interface {
	TrustedRoots(report *machinereport.Report) []trustreport.Root
}

// Providing is implemented by a finder whose items can provide algorithms,
// which the CBOM says with "provides" (what the item can do, not whether the
// machine lets it).
type Providing interface {
	Provides(report *machinereport.Report, b CBOM)
}

// Crowded is implemented by a finder whose items there can be so many of
// on one machine (a developer's Go programs) that the machine's readiness
// line lists only the first few.
type Crowded interface {
	// Crowd says which readiness reasons are the kind's (by their start),
	// how many to list, and the plural noun for "... and 3 more Go
	// programs".
	Crowd() (prefix string, limit int, plural string)
}

// OtherLibrary is one row of the table of other cryptography libraries.
type OtherLibrary struct {
	// Name is the library's name and version, Purpose what it is for, and Where
	// its path.
	Name, Purpose, Where string
	// Algorithms are the post-quantum algorithms it is known to have.
	Algorithms []string
	// NoAlgorithms says that it is known to have none.
	NoAlgorithms bool
	// OtherPaths are further names of the file.
	OtherPaths []string
	// Part and Item say where the policy's verdict for it is kept
	// (judgement.Report.Of(Part, Item)).
	Part, Item string
}
