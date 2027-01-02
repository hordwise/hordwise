// Package schannel is the Windows SChannel subject (see package subject):
// what SChannel, Windows' own TLS, allows. Windows programs that use the
// system's TLS (IIS, Remote Desktop, SQL Server, PowerShell, curl.exe, .NET,
// Exchange and many more) all get what SChannel allows, so its settings
// matter as much as a Linux machine's crypto policy.
//
// This package works only from the report, so a saved one is judged in the same
// way: the verdicts, the readiness part, the SCHANNEL section of the report and
// its CBOM components. Reading the registry is in
// scan/host/collectors/schannel.
package schannel

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/layout"
	tlssubject "github.com/hordwise/hordwise/internal/subject/tls"
)

// Name is the subject's name.
const Name = "schannel"

// findingsName is how the policy's findings name SChannel ("SChannel: allows
// TLS 1.0 (server)").
const findingsName = "SChannel"

// Subject is SChannel as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Stacked = Subject{}
	_ subject.Showing = Subject{}
	_ subject.Tabled  = Subject{}
)

func (Subject) Name() string { return Name }

// AllPrimitives lists the primitives only SChannel gives (the others
// are the TLS scan's), for the policy coverage test.
func AllPrimitives() []string { return []string{"SSL-2.0", "DTLS-1.0", "DTLS-1.2"} }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{Starts: []string{findingsName}}
}

// ReadinessAnswer is empty: SChannel's part counts towards the TLS
// answer, which is worked out with the libraries' (see subject.Stacked).
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *machinereport.Report) bool { return report.SChannel != nil }

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// Stacks gives one part: whether SChannel's groups include an ML-KEM group
// that is switched on. The part names the SChannel DLL, which programs load
// to use it, so the machine's "in use" column can tell if it is used.
func (Subject) Stacks(report *machinereport.Report) []subject.StackPart {
	s := report.SChannel
	if s == nil {
		return nil
	}
	return []subject.StackPart{{PQPart: part(s), File: s.DLL}}
}

// part judges Windows' SChannel by its TLS groups.
func part(s *windowsreport.SChannel) machinereport.PQPart {
	part := machinereport.PQPart{Protocol: machinereport.AnswerTLS, Name: windowsreport.NameSChannel, Version: strconv.Itoa(s.WindowsBuild), What: windowsreport.NameSChannel + " (build " + strconv.Itoa(s.WindowsBuild) + ")",
		PostQuantum: machinereport.ReadyNo, Why: "SChannel's group list has no ML-KEM group"}
	ready := false
	for _, g := range s.Groups {
		if !catalogue.HasKEM(g.Primitives) {
			continue
		}
		if g.Status == windowsreport.StatusEnabled {
			if !ready { // the first is named; the answer rests on them all
				part.Ready(g.Name + " is enabled")
				ready = true
			}
			part.RestsOn = append(part.RestsOn, slices.DeleteFunc(slices.Clone(g.Primitives), func(p string) bool { return !catalogue.IsKEM(p) })...)
			continue
		}
		if ready {
			continue
		}
		part.BySettings = true
		part.Why = "the ML-KEM groups are not enabled. " + g.Name + " is " + statusWords(g.Status, nil)
	}
	if statuses, sides := withoutTLS13(s); ready && len(statuses) > 0 {
		which := []string{}
		for _, status := range statuses {
			which = append(which, statusWords(status, sides[status]))
		}
		part.NotReadyBySettings("the ML-KEM groups are enabled, but they need TLS 1.3, which is " + strings.Join(which, " and "))
	}
	return part
}

// withoutTLS13 lists the sides for which TLS 1.3 is not switched on, by its status, in the
// report's order. The groups are one list for both sides, so where either lacks
// TLS 1.3 the machine is not ready: its services, or its programs, cannot use
// the ML-KEM groups. A report that does not list TLS 1.3 says nothing of it.
func withoutTLS13(s *windowsreport.SChannel) (statuses []string, sides map[string][]string) {
	sides = map[string][]string{}
	for _, p := range s.Protocols {
		if p.Name != "TLS 1.3" || p.Status == windowsreport.StatusEnabled {
			continue
		}
		if sides[p.Status] == nil {
			statuses = append(statuses, p.Status)
		}
		sides[p.Status] = append(sides[p.Status], p.Side+"s")
	}
	return statuses, sides
}

// statusWords is a status as it reads after "is", with the sides it is for if there are
// any: "disabled for servers and clients".
func statusWords(status string, sides []string) string {
	who := strings.Join(sides, " and ")
	switch {
	case status == windowsreport.StatusOnRequest && who != "":
		return "used by " + who + " " + status
	case status == windowsreport.StatusOnRequest:
		return "used " + status
	case who != "":
		return status + " for " + who
	}
	return status
}

// Rows says in the software table where SChannel's verdicts are: it is judged by its
// settings, and not as a whole.
func (Subject) Rows(report *machinereport.Report, _ *judgement.Report, d subject.Drawing) subject.TableRows {
	if report.SChannel == nil {
		return subject.TableRows{}
	}
	row := part(report.SChannel)
	return subject.TableRows{RowCompliance: map[string]string{subject.RowKey(row.Title(), row.Path, row.Item): d.NotAssessed("its settings are judged in Platforms")}}
}

// Judge classifies every protocol version, suite, group and signature
// scheme that can be used, as the network scan classifies them, and the
// smallest keys accepted where suites using them are on.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	s := report.SChannel
	if s == nil {
		return
	}
	fallback := FallbackOf(s, c)
	for i := range s.Protocols {
		version := &s.Protocols[i]
		fallback, use := fallback, ""
		if slices.Contains(version.Primitives, "DTLS-1.2") {
			// Windows has no DTLS 1.3 for it to be the fallback of. The policy has a
			// rule for that (subject.UseWindowsDTLS).
			fallback, use = subject.NotFallback, subject.UseWindowsDTLS
		}
		judgeEntry(c, f, fallback, use, windowsreport.PartSChannelProtocol, windowsreport.ProtocolSideItem(version.Name, version.Side), version, "allows "+version.Name+" ("+version.Side+")")
	}
	lists := []struct {
		fallback subject.Fallback // whether what is classical is a fallback
		use      string           // see Classifier.ClassifyAs
		what     string
		part     string
		entries  []windowsreport.SChannelEntry
	}{
		{fallback, "", "allows cipher suite ", windowsreport.PartSChannelSuite, s.CipherSuites},
		{fallback, subject.UseKeyEstablishment, "allows group ", windowsreport.PartSChannelGroup, s.Groups},
		{subject.NotFallback, subject.UseEndEntity, "allows signature scheme ", windowsreport.PartSChannelScheme, s.SignatureSchemes},
	}
	for _, list := range lists {
		for i := range list.entries {
			judgeEntry(c, f, list.fallback, list.use, list.part, list.entries[i].Name, &list.entries[i], list.what+tlsreport.SchemeLabel(list.entries[i].Name))
		}
	}
	for i := range s.KeySizes {
		k := &s.KeySizes[i]
		if len(k.Primitives) == 0 {
			continue
		}
		verdict := c.Classify(subject.ProtocolTLS, k.Name, k.Primitives)
		f.Judge(windowsreport.PartSChannelKeySize, windowsreport.KeySizeItem(k.Name, k.Bits), verdict)
		f.NoteAbout(findingsName, "accepts keys down to "+strconv.Itoa(k.Bits)+" bits for "+k.Name+" ("+k.Setting+")", verdict)
	}
}

// FallbackOf says whether what is classical is a fallback. Windows' own order of the groups decides, for what
// is switched on.
func FallbackOf(s *windowsreport.SChannel, c subject.Classifier) subject.Fallback {
	enabled := []subject.Exchange{}
	for _, group := range s.Groups {
		if group.Status == windowsreport.StatusEnabled {
			enabled = append(enabled, subject.Exchange{Name: group.Name, Primitives: group.Primitives})
		}
	}
	if statuses, _ := withoutTLS13(s); len(statuses) > 0 {
		return subject.NotFallback // the post-quantum groups cannot be used
	}
	return subject.FallbackInOrder(c, subject.ProtocolTLS, enabled)
}

// judgeEntry classifies one SChannel entry that can be used: enabled, or
// used when an application asks for it (which the finding says). Disabled
// and unsupported entries are not classified.
func judgeEntry(c subject.Classifier, f subject.HostFindings, fallback subject.Fallback, use, part, item string, e *windowsreport.SChannelEntry, what string) {
	if e.Status != windowsreport.StatusEnabled && e.Status != windowsreport.StatusOnRequest {
		return
	}
	primitives := e.Primitives
	if part == windowsreport.PartSChannelSuite {
		primitives = tlssubject.SuitePrimitives(primitives)
	}
	classify := fallback.ClassifyTLS12
	if part == windowsreport.PartSChannelGroup { // one list for every version
		classify = fallback.Classify
	}
	verdict := classify(c, subject.ProtocolTLS, use, e.Name, primitives)
	f.Judge(part, item, verdict)
	if e.Status == windowsreport.StatusOnRequest {
		what += " (" + e.Status + ")"
	} else if strings.HasPrefix(e.Setting, "Windows default") {
		what += " (" + e.Setting + ")"
	}
	f.NoteAbout(findingsName, what, verdict)
}

// Draw shows what Windows' own TLS allows, classified.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	s := report.SChannel
	d.Heading("SCHANNEL")
	d.Explain("SChannel is Windows' own TLS, used by Windows itself and by most Windows programs. This section shows what its settings allow. Where nothing is set, Windows' default is shown.")
	d.Table(2, [][]string{
		{"Windows build:", strconv.Itoa(s.WindowsBuild)},
		{"Read from:", strings.Join(s.RegistryKeys, ", ")},
	})

	drawVersions(s, v, d)
	const preferred = "The list is in Windows' order of preference."
	for _, list := range []struct {
		title   string
		from    string
		part    string
		order   string // what the order of the list means
		entries []windowsreport.SChannelEntry
	}{
		{"Cipher suites", s.CipherSuitesFrom, windowsreport.PartSChannelSuite, preferred + askedForLast(s.CipherSuites), s.CipherSuites},
		{"Key establishment", s.GroupsFrom, windowsreport.PartSChannelGroup, preferred, s.Groups},
		{"Signature schemes", s.SignatureSchemesFrom, windowsreport.PartSChannelScheme, "The list is in the order that Windows gives it.", s.SignatureSchemes},
	} {
		d.Subheading(list.title)
		d.Table(4, [][]string{{"Source:", list.from}})
		if len(list.entries) == 0 {
			continue // the source says why
		}
		d.NoteAt(4, list.order)
		names, rows := entryRows(list.part, list.entries, v, d)
		d.NamedTable(4, names, rows)
	}

	d.Subheading("Smallest keys accepted")
	rows := [][]string{}
	for _, k := range s.KeySizes {
		verdict := v.Of(windowsreport.PartSChannelKeySize, windowsreport.KeySizeItem(k.Name, k.Bits))
		classification := d.VerdictCell(layout.WithoutOwnName(verdict, k.Primitives))
		if verdict.Classification == "" {
			classification = d.NotAssessed("no cipher suite that uses it is enabled")
		}
		rows = append(rows, []string{k.Name, fmt.Sprintf("%d bits", k.Bits), k.Setting, classification})
	}
	d.NamedTable(4, []string{"ALGORITHM", "SMALLEST", "SETTING", d.VerdictColumn()}, rows)
	if len(s.OtherSettings) > 0 {
		d.Subheading("Other SChannel settings")
		d.NoteAt(4, "Hordwise does not take these settings into account in the lists above.")
		for _, setting := range s.OtherSettings {
			d.Line(4, setting)
		}
	}
}

// askedForLast says, for the note above the cipher suites, that the suites used
// only if an application asks for them come last. Windows' own list has them
// there; a list set by group policy may not, and then it gives "".
func askedForLast(suites []windowsreport.SChannelEntry) string {
	asked := false
	for _, suite := range suites {
		if suite.Status == windowsreport.StatusOnRequest {
			asked = true
		} else if asked {
			return ""
		}
	}
	if !asked {
		return ""
	}
	return " Those used only if an application asks for them come last."
}

// drawVersions shows the protocol versions, one row each with both sides, and what set
// those that do not have Windows' default.
func drawVersions(s *windowsreport.SChannel, v *judgement.Report, d subject.Drawing) {
	d.Subheading("Protocol versions")
	rows, set, dtls := [][]string{}, [][]string{}, false
	for i := 0; i+1 < len(s.Protocols); i += 2 {
		server, client := s.Protocols[i], s.Protocols[i+1]
		dtls = dtls || strings.HasPrefix(server.Name, "DTLS ") && (usable(server) || usable(client))
		rows = append(rows, []string{server.Name, server.Status, client.Status, versionCell(server, client, v, d)})
		for _, side := range []windowsreport.SChannelEntry{server, client} {
			if !strings.HasPrefix(side.Setting, windowsDefault) {
				set = append(set, []string{side.Name, side.Side, side.Setting})
			}
		}
	}
	d.NamedTable(4, []string{"VERSION", "SERVER", "CLIENT", d.VerdictColumn()}, rows)
	if dtls {
		d.NoteAt(4, "DTLS is TLS for UDP connections, and few programs use it. Hordwise cannot tell whether any program on this machine does, which means that its verdicts show what Windows allows, not what is in use.")
	}
	if len(set) > 0 {
		d.Subheading("Protocol versions that were changed from Windows' default")
		d.NamedTable(4, []string{"VERSION", "SIDE", "SET BY"}, set)
	}
}

// versionCell is the verdict on a version, which is the same for each side that can use it.
func versionCell(server, client windowsreport.SChannelEntry, v *judgement.Report, d subject.Drawing) string {
	of := func(e windowsreport.SChannelEntry) judgement.Verdict {
		return layout.WithoutOwnName(v.Of(windowsreport.PartSChannelProtocol, windowsreport.ProtocolSideItem(e.Name, e.Side)), e.Primitives)
	}
	switch {
	case usable(server):
		return d.VerdictCell(of(server))
	case usable(client):
		return d.VerdictCell(of(client))
	}
	return d.NotAssessed("")
}

// windowsDefault starts the setting of what nobody has set, and inTheList of what is in a
// list for no other reason than that the list names it.
const (
	windowsDefault = "Windows default"
	inTheList      = "in the list ("
)

// entryRows are the rows of a list, and the names of their columns: Windows' own names and
// what set a status have a column only where there are any.
func entryRows(part string, entries []windowsreport.SChannelEntry, v *judgement.Report, d subject.Drawing) (names []string, rows [][]string) {
	setBy := func(e windowsreport.SChannelEntry) string {
		if e.Status == windowsreport.StatusEnabled || strings.HasPrefix(e.Setting, windowsDefault) {
			return ""
		}
		if strings.HasPrefix(e.Setting, inTheList) && strings.HasSuffix(e.Setting, ")") {
			return "" // more words after the brackets say what is wrong
		}
		return e.Setting
	}
	windowsNames := slices.ContainsFunc(entries, func(e windowsreport.SChannelEntry) bool { return e.WindowsName != "" })
	anySet := slices.ContainsFunc(entries, func(e windowsreport.SChannelEntry) bool { return setBy(e) != "" })

	names = []string{"NAME"}
	if windowsNames {
		names = append(names, "WINDOWS NAME")
	}
	names = append(names, "STATUS")
	if anySet {
		names = append(names, "SET BY")
	}
	names = append(names, d.VerdictColumn())

	for _, e := range entries {
		row := []string{tlsreport.SchemeLabel(e.Name)}
		if windowsNames {
			row = append(row, cmp.Or(e.WindowsName, e.Name))
		}
		row = append(row, e.Status)
		if anySet {
			row = append(row, setBy(e))
		}
		classification := d.NotAssessed("")
		if verdict := v.Of(part, e.Name); verdict.Classification != "" {
			classification = d.VerdictCell(layout.WithoutOwnName(verdict, e.Primitives))
		}
		rows = append(rows, append(row, classification))
	}
	return names, rows
}

// usable says whether an entry can be used: enabled, or used when an
// application asks for it.
func usable(e windowsreport.SChannelEntry) bool {
	return e.Status == windowsreport.StatusEnabled || e.Status == windowsreport.StatusOnRequest
}

// AddToCBOM adds what SChannel allows: one protocol component per TLS
// version enabled for servers or clients ("protocol:schannel:TLS 1.3"),
// listing the usable cipher suites for that version and pointing at the
// same algorithm components a network scan uses, so what Windows allows
// and what a Windows server offers can be compared. (With no TLS version on
// there is no component, and so no algorithm components for the groups and
// signature schemes either.)
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	s := report.SChannel
	allowed := []subject.Algorithm{}
	for _, g := range s.Groups {
		if usable(g) {
			allowed = append(allowed, subject.Algorithm{Name: g.Name, Role: subject.KeyEstablishment, Primitives: g.Primitives})
		}
	}
	for _, scheme := range s.SignatureSchemes {
		if usable(scheme) {
			allowed = append(allowed, subject.Algorithm{Name: scheme.Name, Role: subject.Signature, Primitives: scheme.Primitives})
		}
	}

	// The versions on for either side, in order, with what each side has.
	sides := map[string][]string{}
	order := []string{}
	for _, p := range s.Protocols {
		if !usable(p) || !strings.HasPrefix(p.Name, "TLS ") {
			continue
		}
		if sides[p.Name] == nil {
			order = append(order, p.Name)
		}
		sides[p.Name] = append(sides[p.Name], p.Side+": "+p.Status+" ("+p.Setting+")")
	}
	source := subject.Property{Name: "hordwise:source", Value: "SChannel settings in the registry (Windows build " + fmt.Sprint(s.WindowsBuild) + ")"}
	for _, version := range order {
		suites := []subject.CipherSuite{}
		properties := []subject.Property{source}
		for _, side := range sides[version] {
			properties = append(properties, subject.Property{Name: "hordwise:schannel-side", Value: side})
		}
		for _, suite := range s.CipherSuites {
			isTLS13 := !strings.Contains(suite.Name, "_WITH_")
			if !usable(suite) || isTLS13 != (version == "TLS 1.3") {
				continue
			}
			cs := subject.CipherSuite{Name: suite.Name, Primitives: suite.Primitives}
			if _, id, _, found := tlsreport.CipherSuiteByName(suite.Name); found {
				cs.ID = fmt.Sprintf("0x%04X", id)
			}
			suites = append(suites, cs)
			if suite.Status != "enabled" {
				properties = append(properties, subject.Property{Name: "hordwise:cipher-suite", Value: suite.Name + ": " + suite.Status})
			}
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref: "protocol:schannel:" + version, Name: version + " (allowed by SChannel)",
			Kind: "tls", Version: strings.TrimPrefix(version, "TLS "),
			CipherSuites: suites, Assets: subject.TLSAssets(version, allowed), Properties: properties,
		})
	}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionPlatforms }
