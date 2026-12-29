// Package cryptopolicy is the crypto policy subject (see package subject):
// Red Hat's system-wide crypto policy (RHEL 8 and later, Fedora and their
// relatives), set with update-crypto-policies. One policy controls OpenSSL,
// GnuTLS, NSS, OpenSSH, libssh, Kerberos and Java at once, when they come from the
// distribution's packages. The report's help (package render/output) says
// what it does not cover: programs with their own TLS, and libraries
// installed by hand or bundled.
//
// This package judges it, draws its lists and adds its CBOM components. Reading
// it is package collectors/cryptopolicy. Other subjects use the finished part of
// the report: the libraries are judged by what the policy allows.
package cryptopolicy

import (
	"path"
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/containerpaths"
	"github.com/dernspur/dernspur/internal/data/report/cryptopolicyreport"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/settingreport"
	"github.com/dernspur/dernspur/internal/data/report/tlsreport"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/subject/layout"
)

// Name is the subject's name.
const Name = "crypto_policy"

// Subject is the crypto policy as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Described = Subject{}
	_ subject.Showing   = Subject{}
	_ subject.Unused    = Subject{}
)

func (Subject) Name() string { return Name }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{Starts: []string{"Crypto policy "}}
}

// Paths are the files in images and stopped containers: the scan says which image
// each is in, and whether a layer above hides it (subject.Pathed).
func (Subject) Paths(report *machinereport.Report) []string {
	paths := []string{}
	for _, p := range report.ContainerCryptoPolicies {
		if p.Path != cryptopolicyreport.StateFile { // else a running container's own name for it
			paths = append(append(paths, p.Path), p.OpenSSLConfigs...)
		}
	}
	return paths
}

// UnusedIn gives the openssl.cnf files that bring a policy in and that this image has, but
// does not read.
func (Subject) UnusedIn(report *machinereport.Report, name string, layers []string) []string {
	paths := []string{}
	for _, p := range report.ContainerCryptoPolicies {
		if slices.ContainsFunc(p.NotFollowedIn, func(image containerpaths.Image) bool { return image.Is(name, layers) }) {
			paths = append(paths, p.OpenSSLConfigs...)
		}
	}
	return paths
}

// ReadinessAnswer is empty: the policy gives no readiness part of its own.
// What it allows is used by the libraries' parts and the OpenSSH server's.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

// Present is true if the machine has a policy, or an image or a container. Those are in the
// CBOM only: the software tables show what they mean for the libraries there.
func (Subject) Present(report *machinereport.Report) bool {
	return report.CryptoPolicy != nil || len(report.ContainerCryptoPolicies) > 0
}

// Readiness gives no parts.
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// lists are the algorithm lists the policy gives, in the order the report
// shows them, with how each is judged and drawn.
func lists(c *cryptopolicyreport.Policy) []list {
	return []list{
		{"TLS versions (OpenSSL)", "allows TLS version", cryptopolicyreport.PartPolicyTLSVersion, subject.ProtocolTLS, "", c.TLSVersions, "", false, "opensslcnf", judgement.ClientsOrServers},
		{"TLS groups (OpenSSL)", "allows TLS group", cryptopolicyreport.PartPolicyTLSGroup, subject.ProtocolTLS, subject.UseKeyEstablishment, c.TLSGroups, c.TLSGroupsNote, false, "opensslcnf", judgement.ClientsOrServers},
		{"TLS signature schemes (OpenSSL)", "allows TLS signature scheme", cryptopolicyreport.PartPolicyTLSScheme, subject.ProtocolTLS, subject.UseEndEntity, c.TLSSignatureSchemes, "", false, "opensslcnf", judgement.ClientsOrServers},
		{"TLS groups (GnuTLS)", "allows GnuTLS group", cryptopolicyreport.PartPolicyGnuTLSGroup, subject.ProtocolTLS, subject.UseKeyEstablishment, c.GnuTLSGroups, "", true, "gnutls", judgement.ClientsOrServers},
		{"TLS groups (NSS)", "allows NSS group", cryptopolicyreport.PartPolicyNSSGroup, subject.ProtocolTLS, subject.UseKeyEstablishment, c.NSSGroups, "", true, "nss", judgement.ClientsOrServers},
		{"SSH server key establishment (OpenSSH)", "allows SSH server key establishment", cryptopolicyreport.PartPolicySSHKex, subject.ProtocolSSH, subject.UseKeyEstablishment, c.SSHServerKeyEstablishment, "", false, "opensshserver", ""},
		{"SSH client key establishment (OpenSSH)", "allows SSH client key establishment", cryptopolicyreport.PartPolicySSHClientKex, subject.ProtocolSSH, subject.UseKeyEstablishment, c.SSHClientKeyEstablishment, "", true, "openssh", judgement.Servers},
		{"SSH key establishment (libssh)", "allows libssh key establishment", cryptopolicyreport.PartPolicyLibsshKex, subject.ProtocolSSH, subject.UseKeyEstablishment, c.LibsshKeyEstablishment, "", true, "libssh", judgement.ClientsOrServers},
		{"SSH server host key algorithms (OpenSSH)", "allows SSH server host key algorithm", cryptopolicyreport.PartPolicySSHHostKey, subject.ProtocolSSH, subject.UseEndEntity, c.SSHServerHostKeys, "", false, "opensshserver", ""},
		{"Kerberos encryption types", "allows Kerberos encryption type", cryptopolicyreport.PartPolicyKerberosType, subject.ProtocolMachine, "", c.KerberosTypes, "", true, "krb5", ""},
	}
}

// list is one list of algorithms the policy gives.
type list struct {
	title      string // the heading of its table
	what       string // how a finding says it ("allows TLS group")
	part       string // where its verdicts are kept
	protocol   string // the policy's rules to judge it by
	use        string // what the algorithms are used for (see Classifier.ClassifyAs)
	algorithms []settingreport.Algorithm
	note       string // said instead of the table, if it is not empty
	optional   bool   // left out when empty: older releases have no file for it
	file       string // the policy file it comes from, without its folder and ending
	others     string // who is at the other end, where not only clients (judgement.FallbackFor)
}

// Judge classifies what the policy allows, as the network scan classifies
// the algorithms a server offers.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	policy := report.CryptoPolicy
	if policy == nil {
		return // the policy is an image's
	}
	for _, l := range lists(policy) {
		fallback := fallbackFor(l, report, c)
		for i := range l.algorithms {
			algorithm := &l.algorithms[i]
			classify := fallback.Classify
			if l.part == cryptopolicyreport.PartPolicyTLSVersion {
				classify = fallback.ClassifyTLS12
			}
			verdict := classify(c, l.protocol, l.use, algorithm.Name, algorithm.Primitives)
			if l.others != "" {
				verdict = judgement.FallbackFor(l.others, verdict)
			}
			f.Judge(l.part, algorithm.Name, verdict)
			f.NoteAbout("Crypto policy "+policy.Name, l.what+" "+tlsreport.SchemeLabel(algorithm.Name), verdict)
		}
	}
}

// fallbackFor says whether the classical key exchanges in a list, or the
// older TLS versions, are only a fallback (see subject.Fallback). A list of
// key exchanges is in order of preference, which decides everywhere but in an
// SSH server. The TLS versions go by OpenSSL's groups, which are listed with
// them, or by the machine's software where the policy leaves those alone.
func fallbackFor(l list, report *machinereport.Report, c subject.Classifier) subject.Fallback {
	groups := l.algorithms
	switch {
	case l.protocol == subject.ProtocolTLS && !report.CryptoPolicy.AllowsTLS13():
		return subject.NotFallback // the post-quantum groups cannot be used
	case l.part == cryptopolicyreport.PartPolicyTLSVersion:
		if groups = report.CryptoPolicy.TLSGroups; len(groups) == 0 {
			return subject.MachineTLSFallback(report)
		}
	case l.part == cryptopolicyreport.PartPolicySSHKex:
		return subject.FallbackIfAny(c, l.protocol, subject.SettingExchanges(groups))
	case l.use != subject.UseKeyEstablishment:
		return subject.NotFallback
	}
	return subject.FallbackInOrder(c, l.protocol, subject.SettingExchanges(groups))
}

// Sections says that the policy's lists are drawn with the software they
// rule over: the TLS lists in the TLS section, the SSH lists in the SSH one, and
// Kerberos's, which is neither, with the platforms.
func (Subject) Sections() []subject.Section {
	return []subject.Section{subject.SectionTLS, subject.SectionSSH, subject.SectionPlatforms}
}

// Draw shows every list of the policy, as the report's own sections do.
func (s Subject) Draw(report *machinereport.Report, v *judgement.Report, r *machinereport.PQReadiness, d subject.Drawing) {
	for _, section := range s.Sections() {
		s.DrawIn(section, report, v, r, d)
	}
}

// DrawIn shows the system-wide crypto policy and the algorithms it allows
// for TLS, for SSH or for Kerberos, classified.
func (Subject) DrawIn(section subject.Section, report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	policy := report.CryptoPolicy
	if policy == nil {
		return // the policy is an image's
	}
	protocol := subject.ProtocolTLS
	switch section {
	case subject.SectionSSH:
		protocol = subject.ProtocolSSH
	case subject.SectionPlatforms:
		if len(policy.KerberosTypes) == 0 {
			return
		}
		protocol = subject.ProtocolMachine
	}
	d.Heading("CRYPTO POLICY")
	// The TLS sentence has a help button on "the system's own libraries"
	// (render/output/help.go) that says which they are; the SSH one names
	// them.
	intro := "This section shows the system's crypto policy, which decides which TLS algorithms the system's own libraries allow."
	if protocol == subject.ProtocolSSH {
		intro = "This section shows the system's crypto policy, which decides which SSH algorithms OpenSSH and libssh allow."
	}
	if protocol == subject.ProtocolMachine {
		intro = "Many networks use Kerberos for logging in. This section lists the encryption types that the system's crypto policy allows it to use. " +
			"None of them uses public-key cryptography, which is what a quantum computer could break."
	}
	d.Explain(intro)
	d.Table(2, [][]string{
		{"Policy:", policy.Name + " (set with `update-crypto-policies`)"},
		{"Read from:", d.NoneIfEmpty(strings.Join(filesOf(policy, protocol), ", "))},
	})
	for _, l := range lists(policy) {
		// The lists for the other libraries appear only where the policy
		// has a file for them (older releases have none).
		if l.optional && len(l.algorithms) == 0 {
			continue
		}
		if l.protocol != protocol {
			continue // drawn in the other section
		}
		d.Subheading(l.title)
		if l.note != "" {
			d.NoteAt(4, sentence(l.note))
			continue
		}
		rows := [][]string{}
		for _, a := range l.algorithms {
			rows = append(rows, []string{tlsreport.SchemeLabel(a.Name), d.VerdictCell(layout.WithoutOwnName(v.Of(l.part, a.Name), a.Primitives))})
		}
		d.NamedTable(4, []string{"NAME", d.VerdictColumn()}, rows)
	}
}

// filesOf are the policy's files behind the lists of one protocol. A file that no list
// comes from is given for all of them.
func filesOf(policy *cryptopolicyreport.Policy, protocol string) []string {
	files := []string{}
	for _, file := range policy.Files {
		name, _, _ := strings.Cut(path.Base(file), ".")
		own, others := false, false
		for _, l := range lists(policy) {
			if l.file == name {
				own, others = own || l.protocol == protocol, others || l.protocol != protocol
			}
		}
		if own || !others {
			files = append(files, file)
		}
	}
	return files
}

// sentence makes a short explanation into a sentence for a note: a capital
// first letter and a full stop.
func sentence(words string) string {
	if words == "" {
		return ""
	}
	words = strings.ToUpper(words[:1]) + words[1:]
	if !strings.HasSuffix(words, ".") {
		words += "."
	}
	return words
}

// MachineProperties names the policy on the machine's CBOM component, and those of its images
// and containers.
func (Subject) MachineProperties(report *machinereport.Report) []subject.Property {
	properties := []subject.Property{}
	if report.CryptoPolicy != nil {
		properties = append(properties, subject.Property{Name: "dernspur:crypto-policy", Value: report.CryptoPolicy.Name})
	}
	return append(properties, containerProperties(report)...)
}

// AddToCBOM adds what the policy allows, as protocol components pointing at
// algorithm components: one for each TLS version, one for the OpenSSH
// server and one for Kerberos.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	if policy := report.CryptoPolicy; policy != nil {
		addTLS(policy, "", "", nil, b)
		addSSHServer(policy, b)
		addKerberos(policy, "", "", nil, b)
	}
	addContainers(report, b)
}

// allowedBy ends the name of a component. in is " in Docker image almalinux:9", or "" for
// the machine's own policy.
func allowedBy(policy *cryptopolicyreport.Policy, in string) string {
	return " (allowed by crypto policy " + policy.Name + in + ")"
}

// source says which policy a component is from, and its files.
func source(policy *cryptopolicyreport.Policy) subject.Property {
	return subject.Property{Name: "dernspur:source", Value: "crypto policy " + policy.Name + ": " + strings.Join(policy.Files, ", ")}
}

// refStart starts the reference of every component of a crypto policy.
const refStart = "protocol:crypto-policy:"

// addTLS adds a component for each TLS version that a policy allows OpenSSL. ref tells the
// references of an image's policy from the others, "" for the machine's own, and extra are
// more properties.
func addTLS(policy *cryptopolicyreport.Policy, ref, in string, extra []subject.Property, b subject.CBOM) {
	allowed := []subject.Algorithm{}
	for _, g := range policy.TLSGroups {
		allowed = append(allowed, subject.Algorithm{Name: g.Name, Role: subject.KeyEstablishment, Primitives: g.Primitives})
	}
	for _, s := range policy.TLSSignatureSchemes {
		allowed = append(allowed, subject.Algorithm{Name: s.Name, Role: subject.Signature, Primitives: s.Primitives})
	}
	for _, version := range policy.TLSVersions {
		properties := append([]subject.Property{source(policy)}, extra...)
		if policy.TLSGroupsNote != "" {
			properties = append(properties, subject.Property{Name: "dernspur:note", Value: "groups " + policy.TLSGroupsNote})
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref: refStart + ref + version.Name, Name: version.Name + allowedBy(policy, in),
			Kind: "tls", Version: strings.TrimPrefix(version.Name, "TLS "),
			Assets: subject.TLSAssets(version.Name, allowed), Properties: properties,
		})
	}
}

// addSSHServer adds a component for what the machine's policy allows its OpenSSH server.
func addSSHServer(policy *cryptopolicyreport.Policy, b subject.CBOM) {
	assets := []subject.Asset{}
	for _, kex := range policy.SSHServerKeyEstablishment {
		assets = append(assets, subject.Algorithm{Name: kex.Name, Role: subject.KeyEstablishment, Primitives: kex.Primitives})
	}
	for _, key := range policy.SSHServerHostKeys {
		assets = append(assets, subject.Algorithm{Name: key.Name, Role: subject.Signature, Primitives: key.Primitives})
	}
	if len(assets) > 0 {
		b.AddProtocol(subject.ProtocolComponent{
			Ref: refStart + "SSH server", Name: "SSH server" + allowedBy(policy, ""),
			Kind: "ssh", Version: "2.0", Assets: assets, Properties: []subject.Property{source(policy)},
		})
	}
}

// addKerberos adds a component for what a policy allows Kerberos, if it follows it. The
// other parameters are addTLS's.
func addKerberos(policy *cryptopolicyreport.Policy, ref, in string, extra []subject.Property, b subject.CBOM) {
	if len(policy.KerberosTypes) == 0 {
		return
	}
	assets := []subject.Asset{}
	for _, a := range policy.KerberosTypes {
		assets = append(assets, subject.Algorithm{Name: a.Name, Role: subject.Encryption, Primitives: a.Primitives})
	}
	b.AddProtocol(subject.ProtocolComponent{
		Ref: refStart + ref + "Kerberos", Name: "Kerberos" + allowedBy(policy, in),
		Kind: "other", Version: "5", Assets: assets, Properties: append([]subject.Property{source(policy)}, extra...),
	})
}
