// Package services is the listening services subject (see package subject):
// what the services running on the machine accept when connected to. The
// libraries say what the machine's software can do; a service can still
// switch post-quantum key exchange off, and only asking it shows that.
//
// It is filled only when asked for (--probe-services): the host scan connects
// to the ports its collector chooses (scan/host/collectors/services).
// Here the results are turned into readiness parts, each saying what stops a
// service that is not ready, judged by the policy, and drawn.
package services

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/report/javareport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
	"github.com/hordwise/hordwise/internal/data/servicerules"
	"github.com/hordwise/hordwise/internal/judge/tlsanswer"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/servicesettings"
	"github.com/hordwise/hordwise/internal/subject/tls"
	"github.com/hordwise/hordwise/internal/subject/vnc"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// Name is the subject's name.
const Name = "services"

// Subject is the listening services as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host       = Subject{}
	_ subject.Concluding = Subject{}
	_ subject.Showing    = Subject{}
)

// titleStart is how title begins, which tells the findings about services apart.
const titleStart = "service "

// Shown says the findings about services are listed in this section.
func (Subject) Shown() subject.Shown { return subject.Shown{Starts: []string{titleStart}} }

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *machinereport.Report) bool { return report.ServiceCheck != nil }

// Readiness gives no parts: see Conclude.
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// title names a service in the findings: "service nginx on port 443".
func title(s entry) string { return titleStart + label(s) }

// label names a service in the tables and the reasons: "nginx on port 443". A Java
// server goes by its own name: "Tomcat on port 8443", and so does Proxmox, whose program is Perl. A site other than the port's
// default says so, so that its answer and findings stay apart.
func label(s entry) string {
	return named(s.service) + " on port " + where(s)
}

// named is who listens, as words in a sentence.
func named(s servicereport.Service) string { return cmp.Or(s.Application, wording.List(s.Programs)) }

// programs names who listens: the programs, and the kind of Java server one
// of them is, where told ("java: Tomcat").
func programs(s servicereport.Service) string {
	text := strings.Join(s.Programs, ", ")
	if s.Application != "" {
		text += ": " + s.Application
	}
	return text
}

// portText is a port and who listens on it, "443 (nginx)", or the port alone where that
// is not known: another note says why some programs have no name.
func portText(s entry) string {
	if s.service.Application == "" && unnamed(s.service) {
		return where(s)
	}
	return where(s) + " (" + named(s.service) + ")"
}

// where says which port a service is, for a table or a label: the port, and
// the container and site when it is not the machine's own default.
func where(s entry) string {
	text := strconv.Itoa(s.Port)
	if s.Container != "" {
		text += " in " + s.Container
	}
	if s.site != "" {
		text += " for " + s.site
	}
	return text
}

// service is the report's entry, under a name that lets it be embedded (see
// subject.ReportService).
type service = servicereport.Service

// entry is a service as the readiness parts, the judging, the table and the
// CBOM treat it: the port's default answer, or what one of its other sites
// accepted.
type entry struct {
	service
	site string // the host name sent; empty for the port's default answer
}

// entries lists the services with each of their other sites after them, as
// entries of their own (site set, TLS the site's), so that a site is treated
// like a port. A machine whose ports have no other sites gets one entry for
// each service.
func entries(check *servicereport.Check) []entry {
	all := []entry{}
	for _, s := range check.Services {
		all = append(all, entry{service: s})
		for _, site := range s.Sites {
			other := entry{service: s, site: site.Name}
			other.TLS, other.Sites = site.TLS, nil
			all = append(all, other)
		}
	}
	return all
}

// Conclude gives a readiness part for each service that answered. parts are
// those gathered so far, which tell whether the library a service uses has
// ML-KEM.
func (Subject) Conclude(report *machinereport.Report, parts []machinereport.PQPart) []machinereport.PQPart {
	if report.ServiceCheck == nil {
		return nil
	}
	found := []machinereport.PQPart{}
	for _, s := range entries(report.ServiceCheck) {
		if !countsForTLS(s.service) {
			continue
		}
		answer := answerOf(s.service, report.Trust)
		why, causes := answer.Why, []machinereport.Cause(nil)
		if rest, found := strings.CutPrefix(why, tlsanswer.NoGroup); found {
			why = "accepts TLS 1.3, but no ML-KEM group" + rest
		}
		if s.TLS == nil {
			// A VNC server whose TLS was not read, or has no certificate: what it offers is
			// the cause, not a library.
		} else if answer.Answer == machinereport.ReadyNo && !report.Trust.HasKEM(catalogue.TLSDefault) {
			// The policy file does not trust what the library and the
			// settings could offer, so they are not the cause, and changing
			// them would not help.
		} else if answer.Answer == machinereport.ReadyNo && s.Container != "" {
			// The libraries and settings compared are the machine's own.
			// Only a Traefik's settings are read there.
			if ruling := settingsOf(report, s.service); len(ruling.causes) > 0 {
				why, causes = why+". "+ruling.allowNone()+ruling.advice, ruling.causes
			} else {
				why += ". The cause is unknown, as the service is in a container, whose libraries and settings are not compared" + tlsOptionHint(s.service)
			}
		} else if answer.Answer == machinereport.ReadyNo {
			// A setting stops it, whether or not the library can do it.
			ruling := settingsOf(report, s.service)
			why, causes = why+". "+cause(report, s.service, parts, ruling)+ruling.advice, ruling.causes
		}
		found = append(found, machinereport.PQPart{Protocol: machinereport.AnswerTLS, What: label(s), Causes: causes, PostQuantum: answer.Answer, Why: why,
			Use: machinereport.UseListening, Programs: s.Programs, Ports: []int{s.Port},
			Kind: machinereport.KindService})
	}
	return found
}

// tlsOptionHint says where else to look for what stops a Traefik in Kubernetes:
// its TLS options can be resources of the cluster, which are not files. The
// cluster is not asked, as that needs a login to it.
func tlsOptionHint(s servicereport.Service) string {
	if !strings.HasPrefix(s.Container, "Kubernetes pod ") || !slices.Contains(s.Programs, "traefik") {
		return ""
	}
	return ". It may be a Kubernetes `TLSOption`, which Hordwise does not read: " +
		"look for `curvePreferences` and `maxVersion` in what `kubectl get tlsoptions.traefik.io -A -o yaml` lists"
}

// cause says what stops a service that is not ready, as far as the library
// it uses and the settings that rule ML-KEM out tell.
func cause(report *machinereport.Report, s servicereport.Service, parts []machinereport.PQPart, ruling ruling) string {
	used := librariesOf(report, s, parts)
	if s.Application != "" {
		// A Java program does its own TLS. Libraries it has loaded besides
		// (NSS for Java's PKCS #11, say) only serve it when it asks, so the
		// Java installation is what decides.
		if java := javaParts(used); len(java) > 0 {
			used = java
		}
	}
	names, ready, notReady, settings := []string{}, 0, 0, 0
	for _, part := range used {
		names = append(names, part.Title())
		switch part.PostQuantum {
		case machinereport.ReadyYes:
			ready++
		case machinereport.ReadyNo:
			notReady++
			if part.BySettings {
				settings++
			}
		}
	}
	list, set := strings.Join(names, ", "), len(ruling.causes) > 0
	switch {
	case len(used) == 0 && set:
		return ruling.allowNone() + ". Its TLS library may be a cause too, as Hordwise did not identify it"
	case ready == len(used) && set:
		return ruling.isCause() + ". " + supports(used, names)
	case set:
		return libraryCause(s, used, list, notReady, settings) + ". " + ruling.allowNone()
	case len(used) == 0:
		return "The cause is unknown, as the TLS library it uses was not identified"
	case ready == len(used):
		// It may be a setting that is not read, or the service's own limit.
		return "The cause is its settings or the service itself. " + supports(used, names)
	}
	return libraryCause(s, used, list, notReady, settings)
}

// supports says that all that the service uses for TLS supports ML-KEM.
func supports(used []machinereport.PQPart, names []string) string {
	switch {
	case slices.ContainsFunc(used, func(p machinereport.PQPart) bool { return p.Kind != "" }): // the program itself, or its Java
		if len(used) == 1 {
			return names[0] + " supports ML-KEM"
		}
		return wording.List(names) + " support ML-KEM"
	case len(used) == 1:
		return "Its library, " + names[0] + ", supports ML-KEM"
	}
	return "Its libraries, " + wording.List(names) + ", support ML-KEM"
}

// libraryCause is cause for a service whose libraries are known, and are not all
// ready. list names them; notReady and settings are how many are not, and how many of
// those because of their settings.
func libraryCause(s servicereport.Service, used []machinereport.PQPart, list string, notReady, settings int) string {
	switch {
	case settings == len(used):
		return "The cause is the library's settings (" + list + " does not offer ML-KEM as set up)"
	case notReady == len(used) && len(used) == 1 && s.Application != "" && used[0].Name == javareport.NameJava && used[0].Why != "":
		// A Java installation says why in its own words (too old, FIPS mode).
		return "The cause is its Java installation, " + list + ". " + strings.ToUpper(used[0].Why[:1]) + used[0].Why[1:]
	case notReady == len(used):
		return "The cause is the library (" + list + " cannot do ML-KEM here)"
	}
	switch {
	case notReady > 0:
		return "The cause is unknown. It has loaded " + list + ", and not all of them can do ML-KEM"
	case len(used) == 1:
		return "The cause is unknown. It has loaded " + list + ", which may not offer ML-KEM as it is used here"
	}
	return "The cause is unknown. It has loaded " + list + ", and not all of them are sure to offer ML-KEM as they are used here"
}

// javaParts are the readiness parts of Java installations among parts.
func javaParts(parts []machinereport.PQPart) []machinereport.PQPart {
	var java []machinereport.PQPart
	for _, part := range parts {
		if part.Name == javareport.NameJava {
			java = append(java, part)
		}
	}
	return java
}

// ruling is what settingsOf finds: the settings of a service's programs that rule
// post-quantum key establishment out.
type ruling struct {
	causes          []machinereport.Cause
	names           string // "its setting `a` and its default for `b`"
	several, unsure bool   // more than one is named; one may be for another port
	advice          string // what can be done about them, with wording.Advice before it
}

// otherPort is said of a setting that is not known to be for the service's own port.
const otherPort = " (which may be for another of its ports)"

// allowNone says that the settings allow no ML-KEM, as a sentence.
func (r ruling) allowNone() string {
	text := strings.ToUpper(r.names[:1]) + r.names[1:]
	if r.unsure {
		text += otherPort
	}
	if r.several {
		return text + " allow no ML-KEM"
	}
	return text + " allows no ML-KEM"
}

// isCause says that they are the cause, of a service whose library supports ML-KEM.
func (r ruling) isCause() string {
	if r.unsure {
		return "The cause may be " + r.names + otherPort
	}
	return "The cause is " + r.names
}

// settingsOf gives the settings of the service's programs that rule post-quantum key
// establishment out. One that is known to be for other ports is left out.
func settingsOf(report *machinereport.Report, s servicereport.Service) ruling {
	found, named, fixes := ruling{}, []servicereport.Setting{}, []string{}
	for _, r := range servicesettings.Restrictions(report) {
		// A layout may give a program with its folder ("postfix/master");
		// a running one is named by its file alone.
		if len(r.Setting.Ports) > 0 && !slices.Contains(r.Setting.Ports, s.Port) {
			continue
		}
		if r.Counts() && r.Setting.Container == s.Container && slices.ContainsFunc(r.Setting.Programs, func(p string) bool { return slices.Contains(s.Programs, softwarereport.FileName(p)) }) {
			found.causes = append(found.causes, machinereport.Cause{Item: servicerules.Key(r.Setting), Where: servicerules.Where(r.Setting)})
			named = append(named, r.Setting)
			fixes = append(fixes, r.Fix)
			found.unsure = found.unsure || len(r.Setting.Ports) == 0
		}
	}
	if len(named) == 0 {
		return found
	}
	found.names, found.several = servicesettings.NameAll(named)
	found.advice = wording.Advice + fixes[0]
	if len(fixes) > 1 { // say which setting each is for
		for i := range fixes {
			fixes[i] = servicesettings.SettingName(named[i]) + ", " + fixes[i]
		}
		found.advice = wording.Advice + "for " + strings.Join(fixes, ". For ")
	}
	return found
}

// librariesOf are the parts for the TLS libraries a service's programs have
// loaded (or, for a Go or Java program, the program or installation itself).
// On Windows a service with none of its own uses Windows' SChannel.
func librariesOf(report *machinereport.Report, s servicereport.Service, parts []machinereport.PQPart) []machinereport.PQPart {
	used := map[string]bool{} // the files the service's programs use
	if report.ReadinessFacts != nil {
		for _, file := range report.ReadinessFacts.Files {
			if slices.ContainsFunc(file.Programs, func(p string) bool { return slices.Contains(s.Programs, p) }) {
				used[file.Path] = true
			}
		}
	}
	found := []machinereport.PQPart{}
	for _, part := range parts {
		uses := used[part.Path]
		if part.OldCopy { // the file at its path is the new one
			uses = slices.ContainsFunc(part.Programs, func(p string) bool { return slices.Contains(s.Programs, p) })
		}
		if part.Protocol == machinereport.AnswerTLS && part.Path != "" && uses {
			found = append(found, part)
		}
	}
	if len(found) == 0 && report.Machine.OS == "windows" {
		for _, part := range parts {
			if part.Protocol == machinereport.AnswerTLS && part.Name == windowsreport.NameSChannel {
				found = append(found, part)
			}
		}
	}
	return found
}

// Judge classifies the TLS that each service accepted. What fails for the same reason is
// one finding (serviceFindings), as a line for each cipher suite of every service would
// bury the rest. Certificates are left to the machine's own certificates, which judge
// each one once.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, s := range entries(report.ServiceCheck) {
		if !s.Answered() {
			continue
		}
		found := &serviceFindings{service: title(s), host: f}
		if s.VNC != nil {
			vnc.Subject{}.Judge(asScanned(s.service, report.Trust), c, judgingTypes{found, s})
		}
		if s.TLS == nil {
			found.write()
			continue
		}
		fallback := tls.FallbackOf(s.TLS.KeyEstablishment, c)
		accepted := tlsreport.Report{ProtocolVersions: s.TLS.ProtocolVersions, CipherSuites: s.TLS.CipherSuites}
		tls.JudgeWith(&accepted, fallback, c, recording{found})
		methods := tlsreport.Report{KeyEstablishment: s.TLS.KeyEstablishment, SignatureSchemes: s.TLS.SignatureSchemes}
		tls.JudgeWith(&methods, fallback, c, found)
		found.write()
	}
}

// serviceFindings gathers what one service accepted and the policy does not, by the
// reason: "8 TLS 1.2 cipher suites, such as TLS_..., and 3 key establishment methods,
// such as secp256r1 (P-256)", all quantum-vulnerable. Something with two reasons is
// under both.
type serviceFindings struct {
	service string
	host    subject.HostFindings
	groups  []*reasonGroup
}

// recording is serviceFindings that keeps each verdict in the report's list as well.
type recording struct{ *serviceFindings }

func (r recording) Judge(part, item string, verdict judgement.Verdict) {
	r.host.Judge(part, item, verdict)
}

// reasonGroup is everything of a service that fails for one reason.
type reasonGroup struct {
	classification string
	reason         judgement.Reason // no primitives if its items have different ones
	kinds          []*itemKind
}

// itemKind is the items of one kind in a group.
type itemKind struct {
	name  string // "TLS 1.2 cipher suite"; "" for a protocol version, which is named alone
	items []string
}

// plural names several of the kind.
func (k *itemKind) plural() string {
	if k.name == loginKind {
		return "ways to log in"
	}
	return k.name + "s"
}

// Judge records nothing: the verdicts are kept by the method's name, and another
// service may use the same method differently.
func (*serviceFindings) Judge(_, _ string, _ judgement.Verdict) {}

func (f *serviceFindings) Note(category, name string, verdict judgement.Verdict) {
	switch verdict.Classification {
	case judgement.Compliant, judgement.NotPreferred:
		return
	}
	kind := category
	switch {
	case category == "Protocol version":
		kind = ""
	case category == "Security type":
		kind = loginKind
	case strings.Contains(category, "signature scheme"):
		kind = "signature scheme"
	case !strings.Contains(category, "cipher suite"): // groups, curves and DHE primes
		kind = methodKind
	}
	reasons := verdict.Told()
	if len(reasons) == 0 {
		reasons = []judgement.Reason{{}}
	}
	for _, reason := range reasons {
		if kind == methodKind { // whose name says what the primitive's would
			reason.Primitives = nil
		}
		f.group(verdict.Classification, reason).add(kind, name)
	}
}

// The names of two kinds: what a service can agree keys with, and a VNC server's security types.
const (
	methodKind = "key establishment method"
	loginKind  = "way to log in"
)

// NoteLine records a sentence of its own, which has its reason in it.
func (f *serviceFindings) NoteLine(_, _, line string) {
	f.host.NoteAbout(f.service, line, judgement.Verdict{Classification: judgement.NonCompliant})
}

// group finds the group for a reason, or starts it.
func (f *serviceFindings) group(classification string, reason judgement.Reason) *reasonGroup {
	for _, g := range f.groups {
		if g.classification == classification && g.reason.Text == reason.Text {
			if !slices.Equal(g.reason.Primitives, reason.Primitives) {
				g.reason.Primitives = nil
			}
			return g
		}
	}
	g := &reasonGroup{classification: classification, reason: reason}
	f.groups = append(f.groups, g)
	return g
}

// add puts an item in the group, once: TLS 1.2 and 1.3 share some methods.
func (g *reasonGroup) add(kind, item string) {
	at := slices.IndexFunc(g.kinds, func(k *itemKind) bool { return k.name == kind })
	if at < 0 {
		at = len(g.kinds)
		g.kinds = append(g.kinds, &itemKind{name: kind})
	}
	if !slices.Contains(g.kinds[at].items, item) {
		g.kinds[at].items = append(g.kinds[at].items, item)
	}
}

// String names what is in the group: a version by its name, one item by its kind and
// name, and several by how many there are and the first.
func (g *reasonGroup) String() string {
	parts, last := []string{}, " and "
	for _, k := range g.kinds {
		switch {
		case k.name == "":
			parts = append(parts, k.items...)
		case len(k.items) == 1:
			parts = append(parts, k.name+" "+k.items[0])
		default:
			parts = append(parts, strconv.Itoa(len(k.items))+" "+k.plural()+", such as "+k.items[0])
			last = ", and " // the comma ends "such as"
		}
	}
	if len(parts) < 2 {
		return strings.Join(parts, "")
	}
	end := len(parts) - 1
	return strings.Join(parts[:end], ", ") + last + parts[end]
}

// write notes a finding for each group.
func (f *serviceFindings) write() {
	for _, g := range f.groups {
		verdict := judgement.Verdict{Classification: g.classification}
		if g.reason.Text != "" {
			verdict.Reasons = []judgement.Reason{g.reason}
		}
		f.host.NoteAbout(f.service, g.String(), verdict)
	}
}

// Rows is what the services add to the software tables: whether everything that
// each accepted meets the policy. The LISTENING SERVICES section lists what does not.
func (Subject) Rows(report *machinereport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	compliance, explained := map[string]string{}, map[string]string{}
	if report.ServiceCheck != nil {
		for _, group := range groupFindings(entries(report.ServiceCheck), v.NonCompliant) {
			for _, s := range group.services {
				explained[subject.RowKey(label(s), "", "")] = group.name()
			}
		}
		for _, s := range entries(report.ServiceCheck) {
			if !countsForTLS(s.service) {
				continue // it has no row
			}
			about := func(line string) bool { return strings.HasPrefix(line, title(s)+": ") }
			verdict := judgement.Compliant
			switch {
			case v.Policy == nil:
				continue // nothing was judged
			case slices.ContainsFunc(v.NonCompliant.Lines(), about):
				verdict = judgement.NonCompliant
			case slices.ContainsFunc(v.NotJudged, about):
				verdict = judgement.NotJudged
			case slices.ContainsFunc(v.NotCovered, about):
				verdict = judgement.NotCovered
			case s.TLS == nil:
				continue // a VNC server whose TLS was not read
			}
			compliance[subject.RowKey(label(s), "", "")] = d.ClassCell(verdict, nil)
		}
	}
	return subject.TableRows{RowCompliance: compliance, Explained: explained}
}

// Draw writes a row for each service that answered, and lists the ports
// that were not checked.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	check := report.ServiceCheck
	if check == nil {
		return
	}
	d.Heading("LISTENING SERVICES")
	d.Explain("This table shows what each service accepted when Hordwise connected to it from this machine. " +
		"The result may be different from another machine, as a firewall, gateway or load balancer can be in between.")
	rows := [][]string{{"PORT", "PROGRAM", "PROTOCOL", "TLS VERSIONS", "TLS 1.3 KEY ESTABLISHMENT", "POST-QUANTUM"}}
	reasons, skipped := []string{}, map[string][]string{}
	for _, s := range entries(check) {
		if !s.Answered() {
			if _, seen := skipped[s.NotChecked]; !seen {
				reasons = append(reasons, s.NotChecked)
			}
			skipped[s.NotChecked] = append(skipped[s.NotChecked], portText(s))
			continue
		}
		versions, groups := []string{}, ""
		if s.TLS != nil {
			for _, v := range s.TLS.ProtocolVersions {
				if v.Supported {
					versions = append(versions, v.Version)
				}
			}
			groups = groupsCell(s.TLS.KeyEstablishment.TLS13Groups, report.Trust, d)
		} else if !countsForTLS(s.service) {
			versions = append(versions, "none")
		}
		rows = append(rows, []string{where(s), programs(s.service), s.ProtocolName, strings.Join(versions, ", "),
			groups, d.AnswerText(answerOf(s.service, report.Trust).Answer)})
	}
	// What the table leaves out is said above it, to be read before it.
	for _, s := range check.Services {
		if len(s.NamesSkipped) > 0 {
			d.Note(namesLeftOut(s.Port, s.NamesSkipped))
		}
	}
	for _, reason := range reasons {
		d.Note(noResult(reason, skipped[reason]))
	}
	if !report.Machine.Administrator.IsYes() && slices.ContainsFunc(check.Services, unnamed) {
		d.Note("Some programs have no name here, as Hordwise was not run as root. It connects to those only on well-known ports.")
	}
	if len(rows) > 1 {
		d.HeadedTable(2, rows)
	} else {
		d.Note("(no service answered with TLS)")
	}
	drawVNC(entries(check), v, d)
	drawFindings(entries(check), v.NonCompliant, d)
	listFindings(d, "Could not be judged", v.NotJudged)
	listFindings(d, "Not covered by the policy", v.NotCovered)
}

// groupsCell is the key establishment methods of TLS 1.3 that a service accepted.
func groupsCell(groups []tlsreport.GroupReport, trust judgement.Trust, d subject.Drawing) string {
	names, postQuantum, refused, classical := []string{}, 0, 0, 0
	for _, g := range groups {
		names = append(names, g.Name)
		if trust.HasKEM(g.Primitives) {
			postQuantum++
		} else if _, not := trust.Refusal(g.Primitives); not {
			refused++
		} else {
			classical++
		}
	}
	counts := []string{}
	for _, c := range []struct {
		count int
		what  string
	}{{postQuantum, "post-quantum"}, {refused, "not trusted by the policy"}, {classical, "classical"}} {
		if c.count > 0 {
			counts = append(counts, strconv.Itoa(c.count)+" "+c.what)
		}
	}
	return d.LongList(strings.Join(counts, ", "), names)
}

// noResult says why some ports are not in the table. Only what Hordwise chose not to
// connect to is said to be unchecked.
func noResult(reason string, ports []string) string {
	if servicereport.NotTried(reason) {
		if len(ports) == 1 {
			return "Port " + ports[0] + " was not checked, as " + reason + "."
		}
		// The ports go after the first sentence: some reasons have a second.
		first, second, _ := strings.Cut(reason, ". ")
		if of, found := strings.CutPrefix(first, "it "); found {
			first = "each " + of
		}
		text := "These ports were not checked, as " + first + ": " + strings.Join(ports, ", ") + "."
		if second != "" {
			text += " " + second + "."
		}
		return text
	}
	which, was := "Port "+ports[0], " was"
	if len(ports) > 1 {
		which, was = "Ports "+wording.List(ports), " were"
	}
	if seen, found := strings.CutPrefix(reason, servicereport.NoneAccepted); found {
		text := which + was + " checked, but accepted no TLS connection"
		if seen = strings.TrimPrefix(seen, ": "); seen != "" {
			text += " (" + seen + ")"
		}
		return text + "."
	}
	if reason == servicereport.UnknownProtocol {
		return "Hordwise did not recognise the protocol on p" + strings.TrimPrefix(which, "P") + "."
	}
	return strings.Replace(which, "Port", "There is no result for port", 1) + ": " + reason + "."
}

// findingGroup is the services that have exactly the same findings, which are one entry of
// the list.
type findingGroup struct {
	services []entry
	problems []string
}

// name tells the group from the others of the report: a service is in one group only.
func (g *findingGroup) name() string { return title(g.services[0]) }

// groupFindings puts the services with the same findings together, in the order of the findings.
func groupFindings(services []entry, findings judgement.Findings) []*findingGroup {
	groups := []*findingGroup{}
	for _, finding := range findings {
		at := slices.IndexFunc(services, func(s entry) bool { return title(s) == finding.Item })
		if at < 0 {
			continue
		}
		same := slices.IndexFunc(groups, func(g *findingGroup) bool { return slices.Equal(g.problems, finding.Problems) })
		if same < 0 {
			same = len(groups)
			groups = append(groups, &findingGroup{problems: finding.Problems})
		}
		groups[same].services = append(groups[same].services, services[at])
	}
	return groups
}

// drawFindings lists what each service accepted that the policy does not, each reason on
// a line of its own. Services with the same findings are one entry.
func drawFindings(services []entry, findings judgement.Findings, d subject.Drawing) {
	groups := groupFindings(services, findings)
	if len(groups) == 0 {
		return
	}
	d.Subheading("Non-compliant findings")
	d.Explain("This list shows what the policy does not accept, with the reason. Each is a security risk that should be assessed. " +
		"To see every cipher suite and method, scan the service directly.")
	for _, g := range groups {
		d.Finding(g.name(), together(g.services), g.problems)
	}
}

// together names several services, each program once: "dovecot on ports 110 and 143 and
// slapd on port 389". One in a container, or of a site, is named by itself.
func together(services []entry) string {
	names, ports := []string{}, map[string][]int{}
	for _, s := range services {
		name := label(s)
		if s.Container == "" && s.site == "" {
			name = named(s.service)
			ports[name] = append(ports[name], s.Port)
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for i, name := range names {
		switch list := ports[name]; len(list) {
		case 0:
		case 1:
			names[i] += " on port " + strconv.Itoa(list[0])
		default:
			names[i] += " on ports " + wording.List(wording.Runs(list))
		}
	}
	if len(names) > 1 { // a list of lists, which semicolons keep apart
		return strings.Join(names, "; ")
	}
	return names[0]
}

// unnamed says whether the program listening on the port could not be told.
func unnamed(s servicereport.Service) bool {
	return slices.Contains(s.Programs, processreport.UnknownProgram)
}

// listFindings lists those of the machine's findings that are about a
// service.
func listFindings(d subject.Drawing, heading string, lines []string) {
	ours := []string{}
	for _, line := range lines {
		if strings.HasPrefix(line, titleStart) {
			ours = append(ours, strings.TrimPrefix(line, titleStart))
		}
	}
	if len(ours) > 0 {
		d.List(heading, ours)
	}
}

// AddToCBOM adds the TLS each service accepted as a network scan of it
// would: a protocol component for each version ("protocol:service:8443:TLS
// 1.3"), with its algorithms and certificates. The ports that were not
// checked are properties of the machine, so that a reader does not take
// them to be missing.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	for _, s := range entries(report.ServiceCheck) {
		port := strconv.Itoa(s.Port)
		program := programs(s.service)
		if !s.Answered() {
			b.AddMachineProperty(subject.Property{Name: "hordwise:listening-port-not-checked", Value: where(s) + " (" + program + "): " + s.NotChecked})
			continue
		}
		label, ref := program+" on port "+port, "service:"+port
		if s.Container != "" {
			label += " in " + s.Container
			ref += ":" + s.Container
		}
		if s.site != "" {
			label += " for " + s.site
			ref += ":" + s.site
		}
		if s.VNC != nil {
			server := vnc.Component(s.VNC)
			server.Ref, server.Name = "protocol:"+ref+":VNC", server.Name+" ("+label+")"
			b.AddProtocol(server)
			b.AddNotes(labelled(label, s.VNC.Notes), labelled(label, s.VNC.Problems))
		}
		if s.TLS == nil {
			continue
		}
		b.AddTLS(s.TLS, subject.TLSMode{RefPart: ref, Label: label})
		b.AddNotes(labelled(label, s.TLS.Notes), labelled(label, s.TLS.Problems))
	}
}

// labelled says which service each note or problem is about.
func labelled(label string, lines []string) []string {
	result := []string{}
	for _, line := range lines {
		result = append(result, label+": "+line)
	}
	return result
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionTLS }

// namesLeftOut says which of the names in a web server's settings were not tried on a
// port. The reasons that are a kind of name (servicereport.NamesThatAre) share a sentence.
func namesLeftOut(port int, reasons []string) string {
	kinds, others := []string{}, []string{}
	for _, reason := range reasons {
		if kind, found := strings.CutPrefix(reason, servicereport.NamesThatAre); found {
			kinds = append(kinds, kind)
		} else {
			others = append(others, reason)
		}
	}
	on := "On port " + strconv.Itoa(port) + ", "
	sentences := []string{}
	if len(kinds) > 0 {
		sentences = append(sentences, on+"Hordwise left out any names in the settings that are "+wording.ListOr(kinds)+".")
	}
	for _, other := range others {
		sentences = append(sentences, on+other+".")
	}
	return strings.Join(sentences, " ")
}
