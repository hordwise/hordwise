// Package servicesettings is the service TLS settings subject (see package
// subject): what the configuration of the services installed on a Linux or
// FreeBSD machine says about TLS. A library that can do post-quantum key
// exchange does not mean a service is told to use it, and the setting that
// stops it is the thing to change. The settings are read by
// scan/host/collectors/servicesettings; this package works only from the report.
//
// Only a setting that rules it out changes a readiness answer: an unset one
// leaves the library's own lists, which the machine's libraries answer for. It
// reads stopped services too, which connecting to them (subject services)
// cannot. How the programs are put together, and how to add one, is in
// service.go.
package servicesettings

import (
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/servicereport"
	"github.com/dernspur/dernspur/internal/data/servicerules"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/subject/layout"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// Name is the subject's name.
const Name = "service_settings"

// Subject is the services' TLS settings as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Stacked   = Subject{}
	_ subject.Showing   = Subject{}
	_ subject.Referring = Subject{}
)

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *machinereport.Report) bool { return len(report.ServiceSettings) > 0 }

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// Stacks gives a part for each setting that rules post-quantum key exchange
// out, saying what to change.
func (Subject) Stacks(report *machinereport.Report) []subject.StackPart {
	parts := []machinereport.PQPart{}
	for _, r := range Restrictions(report) {
		if !r.Counts() {
			continue
		}
		parts = append(parts, machinereport.PQPart{Protocol: machinereport.AnswerTLS, What: rowName(r.Setting), Label: label(r.Setting), Path: r.Setting.File, Line: servicerules.LineOf(r.Setting), Item: servicerules.Key(r.Setting),
			PostQuantum: machinereport.ReadyNo, Why: settingText(r.Setting) + " " + r.Why + subject.ToFix(report.Trust, fixFor(r))})
	}
	return subject.OfKind(machinereport.KindSetting, subject.Settings(parts))
}

// Rows is what the settings add to the software tables.
func (s Subject) Rows(report *machinereport.Report, v *judgement.Report, _ subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Extra:   s.extraRows(report),
		Reasons: s.policyReasons(report, v),
	}
}

// extraRows gives a row for each other setting read: those that hold nothing
// back, and those that would but only for connections from the machine
// itself, which cannot be recorded on the way (see Restriction.Counts).
func (Subject) extraRows(report *machinereport.Report) []subject.ExtraRow {
	ruledOut := map[string]Restriction{}
	for _, r := range Restrictions(report) {
		ruledOut[servicerules.Key(r.Setting)] = r
	}
	rows, together := []subject.ExtraRow{}, byContainer(report)
	for _, s := range report.ServiceSettings {
		r, restricted := ruledOut[servicerules.Key(s)]
		remark, only := remarkOn(s, together[s.Container])
		reason := settingText(s) + " was not seen to affect post-quantum key establishment"
		switch {
		case restricted && r.Counts():
			continue // a part of the answer: Stacks has it
		case s.Unused != "":
			reason = settingText(s) + " has no effect: " + whyUnused(s)
		case restricted:
			reason = settingText(s) + " " + r.Why + " (not counted, as it is for local connections only)"
		case remark != "":
			reason = settingText(s) + " " + remark
		}
		rows = append(rows, subject.ExtraRow{Name: rowName(s), Kind: machinereport.KindSetting, Reason: reason, Path: s.File, Line: servicerules.LineOf(s), Item: servicerules.Key(s),
			Only: only && !restricted && s.Unused == ""})
	}
	return rows
}

// whyUnused puts Setting.Unused in words.
func whyUnused(s servicereport.Setting) string {
	switch s.Unused {
	case servicereport.UnusedNoTLS:
		return "it is in a site that takes no TLS connections"
	case servicereport.UnusedOtherSite:
		return "several sites share the port, and " + s.Service + " takes this setting from the first (default) one only"
	case servicereport.UnusedReplaced:
		return "other settings take its place"
	case servicereport.UnusedNotImported:
		return "it is in a piece that no site imports"
	case servicereport.UnusedPlace:
		return s.Service + " ignores this setting there"
	}
	return s.Unused
}

// rowName is how a setting is named in the software tables.
func rowName(s servicereport.Setting) string {
	service := strings.TrimSpace(s.Service + " " + s.Version)
	if isBuiltIn(s) {
		return service + " " + builtInGroups(s) + servicerules.InContainer(s)
	}
	return service + " setting `" + s.Name + "`" + servicerules.InContainer(s)
}

// label is rowName without the setting's name, which the reason beside it starts
// with: "nginx setting".
func label(s servicereport.Setting) string {
	if isBuiltIn(s) {
		return "" // rowName does
	}
	return strings.TrimSpace(s.Service+" "+s.Version) + " setting" + servicerules.InContainer(s)
}

// builtInGroups names what is built in: "key exchange groups", or those for one use
// ("key exchange groups for HTTP/3").
func builtInGroups(s servicereport.Setting) string { return "key establishment groups" + builtInFor(s) }

// builtInFor is " for HTTP/3" if what is built in is for that alone, "" if it is for all.
func builtInFor(s servicereport.Setting) string {
	if what := serviceOf(s).builtIn[s.Name]; what != "" {
		return " for " + what
	}
	return ""
}

// fixFor is the advice, which for a setting from a command line is not about a line in a file.
func fixFor(r Restriction) string {
	if r.Setting.Line == 0 && !r.Setting.Default {
		return strings.ReplaceAll(r.Fix, "remove the line", "remove the option")
	}
	return r.Fix
}

// settingText is a setting and what it says, as the start of a sentence about
// it. Its place is not in it, as reports show that beside the sentence.
func settingText(s servicereport.Setting) string {
	switch {
	case isBuiltIn(s):
		list := "its built-in list" + builtInFor(s)
		if s.Value != servicereport.OnlyClassical { // which the sentence says
			list += " (`" + s.Value + "`)"
		}
		return list
	case s.Default:
		return "`" + s.Name + "` is not set. Its default (`" + shownValue(s) + "`)"
	}
	return "`" + s.Name + " " + shownValue(s) + "`"
}

// titleStart is how the findings about a setting begin.
const titleStart = "setting of "

// findingTitle names a setting in the findings. It has the setting's name as
// well as its place, as one line can hold several (HAProxy's bind).
func findingTitle(s servicereport.Setting) string {
	return titleStart + s.Service + " " + SettingName(s) + " at " + servicerules.Where(s)
}

// Shown says those findings are in the rows of the Settings table (policyReasons).
func (Subject) Shown() subject.Shown { return subject.Shown{Starts: []string{titleStart}} }

// Judge classifies the TLS versions the settings switch on by name, and the cipher
// suites their lists allow (judgeCiphers).
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	alone := map[string]bool{} // the settings that switch TLS 1.3 off
	for _, r := range Restrictions(report) {
		if r.Why == noTLS13 {
			alone[servicerules.Key(r.Setting)] = true
		}
	}
	for _, s := range report.ServiceSettings {
		judgeCiphers(s, report.ServiceSettings, c, f)
		// TLS 1.2 is a fallback only beside TLS 1.3, which alone has
		// post-quantum key exchange, and only if the software has it. A
		// setting that does not name TLS 1.3 may still leave it on: it gives
		// the lowest version ("ssl_min_protocol = TLSv1.2"), or is a switch
		// for one version (vsftpd). One that gives the highest is reported
		// by itself.
		fallback := subject.MachineTLSFallback(report)
		if alone[servicerules.Key(s)] {
			fallback = subject.NotFallback
		}
		for _, version := range VersionsNamed(s) {
			verdict := fallback.ClassifyTLS12(c, subject.ProtocolTLS, "", version, []string{strings.Replace(version, " ", "-", 1)})
			f.Judge(partVersion, version, verdict)
			verdict = layout.WithoutOwnName(verdict, []string{strings.Replace(version, " ", "-", 1)})
			if counts(s) {
				f.NoteAbout(findingTitle(s), "Protocol version "+version, verdict)
			}
		}
	}
}

// SettingName names a setting for a reader.
func SettingName(s servicereport.Setting) string {
	switch {
	case isBuiltIn(s):
		return "its built-in " + builtInGroups(s)
	case s.Default:
		return "`" + s.Name + "` (not set)"
	}
	return "`" + s.Name + "`"
}

// NameAll names settings of one program in a sentence, each name once: "its
// settings `a` and `b` and its default for `c`". several says that it is more than one.
func NameAll(settings []servicereport.Setting) (text string, several bool) {
	set, defaults, phrases := []string{}, []string{}, []string{}
	add := func(list *[]string, name string) {
		if !slices.Contains(*list, name) {
			*list = append(*list, name)
		}
	}
	for _, s := range settings {
		switch {
		case isBuiltIn(s):
			add(&phrases, "its built-in "+builtInGroups(s))
		case s.Default:
			add(&defaults, "`"+s.Name+"`")
		default:
			add(&set, "`"+s.Name+"`")
		}
	}
	several = len(set)+len(defaults) > 1 || len(phrases) > 0 // "groups" are several
	if len(defaults) > 0 {
		phrases = slices.Insert(phrases, 0, "its default for "+wording.List(defaults))
	}
	switch {
	case len(set) == 1:
		phrases = slices.Insert(phrases, 0, "its setting "+set[0])
	case len(set) > 1:
		phrases = slices.Insert(phrases, 0, "its settings "+wording.List(set))
	}
	return wording.List(phrases), several
}

// shownValue is a setting's value, saying so if it was set to nothing.
func shownValue(s servicereport.Setting) string {
	if s.Value == "" {
		if s.Service == servicereport.HAProxy {
			return "(on)" // a word that stands alone
		}
		return "(empty)"
	}
	return s.Value
}

// partVersion names the verdicts on the versions in the report's verdicts.
const partVersion = "service_setting_version"

// policyReasons says, for each setting that names a TLS version, or allows a cipher
// suite, the policy finds non-compliant, so in its row of the Settings table.
func (Subject) policyReasons(report *machinereport.Report, v *judgement.Report) map[string]string {
	reasons := map[string]string{}
	for _, s := range report.ServiceSettings {
		start := findingTitle(s) + ": "
		for _, line := range v.NonCompliant.Lines() {
			if finding, found := strings.CutPrefix(line, start); found {
				key := subject.RowKey(rowName(s), s.File, servicerules.Key(s))
				reasons[key] = strings.TrimSpace(reasons[key] + " " + notAccepted(finding))
			}
		}
	}
	return reasons
}

// Draw writes nothing: the settings are rows of the Settings table in the
// TLS software (Stacks, extraRows and policyReasons).
func (Subject) Draw(*machinereport.Report, *judgement.Report, *machinereport.PQReadiness, subject.Drawing) {
}

// componentPrefix starts the references of the services' components.
const componentPrefix = "service-settings:"

// AddToCBOM adds a component for each service whose configuration says
// something about TLS, with each setting as written and where. It gives no
// verdicts: the CBOM holds facts only.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	names, byService := []string{}, map[string][]servicereport.Setting{}
	for _, s := range report.ServiceSettings {
		if _, seen := byService[s.Service]; !seen {
			names = append(names, s.Service)
		}
		byService[s.Service] = append(byService[s.Service], s)
	}
	for _, name := range names {
		settings := byService[name]
		version := commonVersion(settings)
		properties := []subject.Property{}
		for _, s := range settings {
			properties = append(properties, subject.Property{Name: "dernspur:tls-setting", Value: settingFact(s, version)})
		}
		b.AddApplication(subject.ApplicationComponent{Ref: componentPrefix + name, Name: name, Version: version,
			Description: "TLS settings read from its configuration", Properties: properties})
	}
}

// commonVersion is the service's version, if the settings that give one
// agree: two installations (PostgreSQL's clusters) can differ.
func commonVersion(settings []servicereport.Setting) string {
	version := ""
	for _, s := range settings {
		switch {
		case s.Version == "" || s.Version == version:
		case version == "":
			version = s.Version
		default:
			return ""
		}
	}
	return version
}

// settingFact puts one setting in words: its name, value and place. version
// is the component's, so that only a different one is said here.
func settingFact(s servicereport.Setting, version string) string {
	text := s.Name + " " + shownValue(s) + " (" + servicerules.Where(s)
	switch {
	case isBuiltIn(s):
		text = "built-in " + builtInGroups(s) + " " + s.Value + " (" + servicerules.Where(s)
	case s.Default:
		text = s.Name + " not set, which means " + s.Value + " (" + servicerules.Where(s)
	}
	if s.Version != "" && s.Version != version {
		text += ", version " + s.Version
	}
	if s.LocalOnly {
		text += ", local connections only"
	}
	if s.Unused != "" {
		text += ", no effect"
	}
	return text + ")"
}

// MachineRefs says that each machine has its own such components: the same
// service is set differently on different machines.
func (Subject) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: componentPrefix, PerMachine: true}}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionTLS }

// notAccepted puts a finding about a setting in sentences for its row, one for each
// reason: "Protocol version TLS 1.2 (why)" becomes "The policy does not accept TLS 1.2
// (why).". A finding has its problems on one line, "a (why); b (why)", and says once a
// first word that all of them share ("Protocol version TLS 1.0 (why); version TLS 1.1 (why)").
// The cipher suites share a sentence: "6 of its cipher suites, such as A (why), and 4,
// such as B (why)."
func notAccepted(finding string) string {
	const between = "); "
	const manySuites = " cipher suites, such as "
	sentences, suites := []string{}, []string{}
	problems := strings.Split(finding, between)
	for i, problem := range problems {
		for _, start := range []string{"Protocol ", "version ", "allows "} {
			problem = strings.TrimPrefix(problem, start)
		}
		if i < len(problems)-1 {
			problem += ")" // which the split took
		}
		if count, rest, many := strings.Cut(problem, manySuites); many {
			if !slices.ContainsFunc(suites, func(s string) bool { return strings.Contains(s, " of its"+manySuites) }) {
				count += " of its cipher suites"
			}
			suites = append(suites, count+", such as "+rest)
			continue
		} else if strings.HasPrefix(problem, "cipher suite ") {
			suites = append(suites, problem)
			continue
		}
		sentences = append(sentences, "The policy does not accept "+problem+".")
	}
	if last := len(suites) - 1; last > 0 {
		suites[last] = "and " + suites[last]
	}
	if len(suites) > 0 {
		sentences = append(sentences, "The policy does not accept "+strings.Join(suites, ", ")+".")
	}
	return strings.Join(sentences, " ")
}
