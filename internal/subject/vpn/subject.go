// Package vpn is the VPN subject (see package subject): what the machine's
// own IPsec (strongSwan, Libreswan) and WireGuard software and settings
// allow, and whether each connection would keep recorded traffic secret from
// a quantum computer.
//
// This package works only from the report, so a saved one is judged in the same
// way: whether the software can do ML-KEM (software.go), each connection's
// answer (answers.go), the verdicts, the VPN section of the report and
// its CBOM components (this file). Reading the machine is in
// scan/host/collectors/vpn; ikeproposal/, which both use, reads the proposals.
package vpn

import (
	"strconv"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/ikereport"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/vpnreport"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/subject/ike"
	"github.com/dernspur/dernspur/internal/subject/layout"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// Name is the subject's name.
const Name = "vpn"

// readinessProtocol is what the machine's summary calls these parts.
const readinessProtocol = machinereport.AnswerVPN

// Subject is the VPN settings as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Stacked = Subject{}
	_ subject.Pathed  = Subject{}
	_ subject.Showing = Subject{}

	_ subject.Answering = Subject{}
)

func (Subject) Name() string { return Name }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{Contains: []string{" allows strongSwan key establishment: ", " allows Libreswan key establishment: ", " uses WireGuard key establishment: "}}
}

// Paths are the files and folders the findings are at (see
// subject.Pathed).
func (Subject) Paths(report *machinereport.Report) []string {
	paths := []string{}
	if report.VPN != nil {
		for _, c := range report.VPN.IPsec {
			paths = append(paths, c.File)
		}
		for _, t := range report.VPN.WireGuard {
			paths = append(paths, t.File)
		}
		paths = append(paths, report.VPN.NotRead...)
	}
	return paths
}

// ReadinessAnswer describes the answer the parts make up. It is worked out
// with the stacks' (see Stacks), but shown among the machine's own answers.
func (Subject) ReadinessAnswer() subject.MachineAnswer {
	return subject.MachineAnswer{Protocol: readinessProtocol, Label: "VPN", HarvestNow: true}
}

// Present: VPN software is worth a section even if no connection is set up.
func (Subject) Present(report *machinereport.Report) bool {
	return report.VPN != nil || len(report.VPNSoftware) > 0
}

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// AnswerEntries gives each connection and tunnel its post-quantum answer
// (subject.Answering).
func (Subject) AnswerEntries(report *machinereport.Report) {
	if report.VPN == nil {
		return
	}
	libreswan, _ := report.PackageVersion(vpnreport.LibreswanPackage)
	for i := range report.VPN.IPsec {
		answerIPsec(report.Trust, &report.VPN.IPsec[i], report.FIPSMode.IsYes(), libreswan)
	}
	for i := range report.VPN.WireGuard {
		answerWireGuard(&report.VPN.WireGuard[i])
	}
}

// Stacks gives the software found, each with whether it can do ML-KEM, and
// a part for each connection and tunnel, and each file that could not be
// read. The software is asked for whether or not any settings were found.
func (Subject) Stacks(report *machinereport.Report) []subject.StackPart {
	parts := softwareParts(report)
	if report.VPN != nil {
		parts = append(parts, subject.Settings(vpnParts(report.VPN))...)
	}
	return parts
}

// settings are the report's VPN settings, empty ones if none were found (nil).
func settings(report *machinereport.Report) *vpnreport.Settings {
	if report.VPN == nil {
		return &vpnreport.Settings{}
	}
	return report.VPN
}

// ipsecPart says which part a connection's key establishment is judged in. If ML-KEM is
// asked for first, the classical methods are only for the other side without it, or, if
// it is required, half of a hybrid.
func ipsecPart(trust judgement.Trust, connection *vpnreport.IPsecConnection) string {
	switch {
	case requiresTrusted(trust, connection):
		return vpnreport.PartVPNKexHybrid
	case connection.PostQuantum == machinereport.ReadyYes:
		return vpnreport.PartVPNKexFallback
	}
	return vpnreport.PartVPNKex
}

// wireGuardPart says which part a tunnel's X25519 is judged in.
func wireGuardPart(tunnel *vpnreport.WireGuardTunnel) string {
	if tunnel.PostQuantum == machinereport.ReadyYes {
		return vpnreport.PartWireGuardKexPreshared
	}
	return vpnreport.PartWireGuardKex
}

// presharedReason is why X25519 is accepted in a tunnel whose peers all have a pre-shared key.
const presharedReason = "a pre-shared key also protects the traffic"

// keyNotChecked is why X25519 is not judged in a tunnel with a pre-shared key that is kept
// outside the file.
const keyNotChecked = "Dernspur could not check whether every peer has a pre-shared key"

// Judge classifies what the VPN settings allow: IPsec key exchanges by the
// IKE rules, and WireGuard's X25519.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	vpn := settings(report)
	for i := range vpn.IPsec {
		connection := &vpn.IPsec[i]
		part := ipsecPart(report.Trust, connection)
		fallback, use := subject.NotFallback, subject.UseKeyEstablishment
		switch part {
		case vpnreport.PartVPNKexHybrid:
			use = subject.UseHybridClassical
		case vpnreport.PartVPNKexFallback:
			fallback = subject.IsFallback
		}
		for _, algorithm := range connection.KeyEstablishment {
			verdict := fallback.Classify(c, subject.ProtocolIKE, use, algorithm.Name, algorithm.Primitives)
			// Either end can be the client: a laptop's gateway is the server, and of
			// two joined offices, the one that starts the connection is the client.
			verdict = judgement.FallbackFor(judgement.ClientsOrServers, verdict)
			f.Judge(part, algorithm.Name, verdict)
			f.Note(connection.ProposalsSetIn+" allows "+connection.Software+" key establishment", algorithm.Name, verdict)
		}
	}
	for i := range vpn.WireGuard {
		tunnel := &vpn.WireGuard[i]
		if tunnel.Peers == 0 {
			continue // nobody uses it
		}
		if tunnel.PostQuantum == machinereport.ReadyUnknown {
			continue // whether X25519 is all that protects it is not known (keyNotChecked)
		}
		part := wireGuardPart(tunnel)
		for _, algorithm := range tunnel.KeyEstablishment {
			use := subject.UseKeyEstablishment
			if part == vpnreport.PartWireGuardKexPreshared {
				use = subject.UseHybridClassical // the key is mixed into X25519's, which is then half of a hybrid
			}
			verdict := c.ClassifyAs(subject.ProtocolIKE, use, algorithm.Name, algorithm.Primitives)
			if use == subject.UseHybridClassical && verdict.Classification == judgement.Compliant && len(verdict.Reasons) == 0 {
				verdict = judgement.Because(judgement.Compliant, presharedReason)
			}
			f.Judge(part, algorithm.Name, verdict)
			f.Note(tunnel.File+" uses WireGuard key establishment", algorithm.Name, verdict)
		}
	}
}

// answerLabel is the label of a post-quantum answer in this section.
const answerLabel = "Post-quantum key establishment:"

// Draw lists the VPN software, then the IPsec connections and WireGuard tunnels found
// in the machine's VPN settings, and whether each protects recorded traffic.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, r *machinereport.PQReadiness, d subject.Drawing) {
	vpn := settings(report)
	if r != nil && r.Answer(readinessProtocol) != "" {
		d.OpenTopic() // the answer is about the software and the connections, so it is above both
		d.Table(0, [][]string{{answerLabel, d.TopicText(r.Answer(readinessProtocol))}})
	}
	if len(report.VPNSoftware) > 0 {
		d.Heading("SOFTWARE")
		d.Explain("This section lists the VPN software on this machine, and whether it supports post-quantum key establishment.")
		d.NamedTable(2, []string{"NAME", "POST-QUANTUM", "REASON", "PATH"}, softwareRows(report, r, d))
	}
	d.Heading("CONNECTIONS")
	d.Explain("This section lists the VPN connections set up on this machine (strongSwan, Libreswan, WireGuard). It shows whether traffic recorded today would stay secret from a future quantum computer. " +
		"Only key establishment is judged. The other algorithms in the IKE and ESP proposals are listed, but not judged.")
	if n := len(vpn.NotRead); n > 0 {
		them := "them"
		if n == 1 {
			them = "it"
		}
		d.Note("Dernspur could not read " + wording.List(vpn.NotRead) + ". To read " + them + ", run Dernspur as root.")
	}
	if len(vpn.IPsec)+len(vpn.WireGuard) == 0 {
		d.Line(2, "None were found.")
	}
	columns := []string{"KEY ESTABLISHMENT", d.VerdictColumn()}
	for i := range vpn.IPsec {
		c := &vpn.IPsec[i]
		d.Subheading(c.Software + " connection " + c.Name)
		proposals := proposalList(d, c.Proposals)
		if c.Proposals == "" {
			proposals = "not set, which means that " + c.Software + " uses its own defaults"
		}
		rows := [][]string{{"File:", c.File}, {"IKE version:", c.IKEVersion}, {"IKE proposals:", proposals}}
		if c.ProposalsSetIn != "" && c.ProposalsSetIn != c.File {
			rows = append(rows, []string{"Set in:", c.ProposalsSetIn})
		}
		for _, esp := range c.ESPProposals {
			rows = append(rows, []string{"ESP proposals:", proposalList(d, esp)})
		}
		d.Table(4, append(rows, []string{answerLabel, d.AnswerText(c.PostQuantum)}, []string{"Reason:", c.Why}))
		if len(c.KeyEstablishment) > 0 {
			d.Gap()
			d.NamedTable(4, columns, layout.IKEAlgorithmRows(d, c.KeyEstablishment, v, ipsecPart(report.Trust, c)))
		}
	}
	for i := range vpn.WireGuard {
		t := &vpn.WireGuard[i]
		d.Subheading("WireGuard tunnel " + t.Name)
		rows := [][]string{{"File:", t.File}, {"Set up with:", t.Source}, {"Peers:", peersText(t)}}
		if t.PostQuantum != "" {
			rows = append(rows, []string{answerLabel, d.AnswerText(t.PostQuantum)}, []string{"Reason:", t.Why})
		} else {
			rows = append(rows, []string{answerLabel, "not assessed, as " + t.Why})
		}
		d.Table(4, rows)
		algorithms := [][]string{}
		for _, a := range t.KeyEstablishment {
			cell := d.NotAssessed("")
			switch {
			case t.Peers == 0:
			case t.PostQuantum == machinereport.ReadyUnknown:
				cell = d.NotAssessed(keyNotChecked)
			default:
				cell = d.VerdictCell(layout.WithoutOwnName(v.Of(wireGuardPart(t), a.Name), a.Primitives))
			}
			algorithms = append(algorithms, []string{a.Name, cell})
		}
		d.Gap()
		d.NamedTable(4, columns, algorithms)
	}
}

// proposalList is a list of proposals as it is shown: with a space after each comma, and
// in a pop-up on a web page if it is long.
func proposalList(d subject.Drawing, proposals string) string {
	list := strings.Split(proposals, ",")
	for i := range list {
		list[i] = strings.TrimSpace(list[i])
	}
	return d.LongList(wording.Count(len(list), "proposal"), list)
}

// peersText counts a tunnel's peers, and those with a pre-shared key.
func peersText(t *vpnreport.WireGuardTunnel) string {
	if t.Peers == 0 {
		return "none"
	}
	text := wording.Count(t.Peers, "peer") + ", " + strconv.Itoa(t.PeersWithPresharedKey) + " with a pre-shared key"
	if t.PeersKeyElsewhere > 0 {
		text += ", " + strconv.Itoa(t.PeersKeyElsewhere) + " with one kept outside the file"
	}
	return text
}

// AddToCBOM adds a protocol component for each IPsec connection and
// WireGuard tunnel, pointing at the key exchanges it allows. An IPsec key
// exchange is the same component a network scan of IKE gives (ML-KEM as an
// additional key exchange, as the scan tests it). The proposals as written
// are kept in a property, so nothing is lost.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	vpn := settings(report)
	for _, c := range vpn.IPsec {
		properties := []subject.Property{{Name: "dernspur:source", Value: c.File}, {Name: "dernspur:ike-version", Value: c.IKEVersion},
			{Name: "dernspur:ike-proposals", Value: c.Proposals}}
		if c.Proposals == "" {
			properties[2].Value = "not set: " + c.Software + "'s default proposals"
		}
		if c.ProposalsSetIn != "" && c.ProposalsSetIn != c.File {
			properties = append(properties, subject.Property{Name: "dernspur:ike-proposals-set-in", Value: c.ProposalsSetIn})
		}
		for _, esp := range c.ESPProposals {
			properties = append(properties, subject.Property{Name: "dernspur:esp-proposals", Value: esp})
		}
		version := "2"
		if c.IKEVersion == "IKEv1" {
			version = "1"
		}
		// The key exchanges are the same components a network scan of IKE
		// gives, with ML-KEM as an additional key exchange, as the scan
		// tests it. IKEv2 lists them as its transform types too.
		classical, mlkem := []ikereport.AlgorithmReport{}, []ikereport.AlgorithmReport{}
		for _, a := range c.KeyEstablishment {
			if a.ID >= 35 && a.ID <= 37 {
				mlkem = append(mlkem, a)
			} else {
				classical = append(classical, a)
			}
		}
		component := subject.ProtocolComponent{
			Ref:        "protocol:ipsec:" + c.File + ":" + c.Name,
			Name:       c.Software + " connection " + c.Name,
			Kind:       "ike",
			Version:    version,
			Properties: properties,
			Assets: append(ike.Assets("ke", subject.KeyEstablishment, classical),
				ike.Assets("additional-ke", subject.KeyEstablishment, mlkem)...),
		}
		if version == "2" && len(c.KeyEstablishment) > 0 {
			component.IKEv2 = &subject.IKETransforms{KeyEstablishment: classical, Additional: mlkem}
		}
		b.AddProtocol(component)
	}
	for _, t := range vpn.WireGuard {
		var algorithms []subject.Asset
		for _, a := range t.KeyEstablishment {
			algorithms = append(algorithms, subject.Algorithm{Name: a.Name, Role: subject.KeyEstablishment, Primitives: a.Primitives})
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:  "protocol:wireguard:" + t.File,
			Name: "WireGuard tunnel " + t.Name,
			Kind: "other",
			Properties: []subject.Property{{Name: "dernspur:source", Value: t.File + " (" + t.Source + ")"},
				{Name: "dernspur:wireguard-peers", Value: strconv.Itoa(t.Peers)},
				{Name: "dernspur:wireguard-peers-with-preshared-key", Value: strconv.Itoa(t.PeersWithPresharedKey)}},
			Assets: algorithms,
		})
	}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionVPN }
