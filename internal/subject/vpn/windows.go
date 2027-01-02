package vpn

// This file is Windows' own VPN server (Routing and Remote Access): what each type of VPN
// that is on means for traffic recorded today.
//
//   - IKEv2: none of Windows' choices has ML-KEM, neither its default policy nor a custom one, up
//     to the Server 2028 preview (build 29706).
//   - L2TP: IKEv1, which has no ML-KEM.
//   - PPTP: no public-key cryptography at all, and its encryption is broken.
//   - SSTP: Windows' own TLS, which makes its answer that of SChannel.
//
// Windows does not say what its default policies allow. defaultGroups holds what network scans
// showed.

import (
	"slices"

	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/pptpreport"
	"github.com/hordwise/hordwise/internal/data/report/vpnreport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/ike"
	"github.com/hordwise/hordwise/internal/subject/layout"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// windowsServerName is what the report calls the server.
const windowsServerName = "Windows VPN server"

// windowsFinding starts the findings about it, which its section shows too (Shown).
const windowsFinding = windowsServerName + " allows "

// defaultGroups are the key establishment methods of Windows' default policies, by IANA number.
// Measured on Windows Server 2022 (IKEv2) and the Server 2028 preview. The setting for the
// encryption level changes the ciphers only.
var defaultGroups = map[string][]int{
	vpnreport.TypeIKEv2: {2},
	vpnreport.TypeL2TP:  {20, 2},
}

// windowsGroups are the key establishment methods that a type of VPN allows: those of its custom
// policy, or else of Windows' default one. SSTP's are SChannel's, and PPTP has none.
func windowsGroups(t vpnreport.WindowsVPNType) []ikereport.AlgorithmReport {
	if t.CustomPolicy != nil {
		return []ikereport.AlgorithmReport{t.CustomPolicy.KeyEstablishment}
	}
	groups := []ikereport.AlgorithmReport{}
	for _, id := range defaultGroups[t.Name] {
		groups = append(groups, ikereport.DescribeKeyEstablishment(id))
	}
	return groups
}

// typesOn are the server's types of VPN that are on. None without a server.
func typesOn(vpn *vpnreport.Settings) []vpnreport.WindowsVPNType {
	if vpn == nil || vpn.WindowsServer == nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(vpn.WindowsServer.Types), func(t vpnreport.WindowsVPNType) bool { return !t.Enabled })
}

// Conclude gives a part for each type of VPN that is on. parts are those gathered so far, which
// tell whether Windows' own TLS has ML-KEM (subject.Concluding).
func (Subject) Conclude(report *machinereport.Report, parts []machinereport.PQPart) []machinereport.PQPart {
	found := []machinereport.PQPart{}
	for _, t := range typesOn(report.VPN) {
		answer, why := windowsAnswer(t, parts)
		found = append(found, machinereport.PQPart{Protocol: readinessProtocol, Name: windowsServerName, Item: t.Name,
			What: windowsServerName + ", " + t.Name, PostQuantum: answer, Why: why})
	}
	return found
}

// windowsAnswer says whether a type of VPN has post-quantum key establishment, and why.
func windowsAnswer(t vpnreport.WindowsVPNType, parts []machinereport.PQPart) (answer, why string) {
	switch t.Name {
	case vpnreport.TypeIKEv2:
		if t.CustomPolicy != nil {
			return machinereport.ReadyNo, "its custom policy has no ML-KEM, which Windows does not offer for IKEv2"
		}
		return machinereport.ReadyNo, "Windows' default policy for IKEv2 has no ML-KEM"
	case vpnreport.TypeL2TP:
		return machinereport.ReadyNo, "uses IKEv1, which has no post-quantum key establishment"
	case vpnreport.TypePPTP:
		return machinereport.ReadyNo, "PPTP has no post-quantum key establishment"
	}
	// SSTP
	if t.TLSElsewhere {
		return machinereport.ReadyUnknown, "TLS is handled by another machine in front of this one. To check it, scan that machine over the network"
	}
	i := slices.IndexFunc(parts, func(p machinereport.PQPart) bool {
		return p.Protocol == machinereport.AnswerTLS && p.Name == windowsreport.NameSChannel
	})
	switch {
	case i < 0 || parts[i].PostQuantum == machinereport.ReadyUnknown:
		return machinereport.ReadyUnknown, "uses Windows' own TLS (SChannel), and whether that has ML-KEM is not known"
	case parts[i].PostQuantum == machinereport.ReadyYes:
		return machinereport.ReadyYes, "uses Windows' own TLS (SChannel), which has ML-KEM"
	}
	return parts[i].PostQuantum, "uses Windows' own TLS (SChannel), which is not ready"
}

// wholeProtocol is the protocol that a type of VPN is judged by as a whole, "" for none: the
// policy's names for it are those of a network scan.
func wholeProtocol(t vpnreport.WindowsVPNType) (protocol, name string, primitives []string) {
	switch t.Name {
	case vpnreport.TypeL2TP:
		return subject.ProtocolIKE, "IKEv1", ikereport.IKEv1Primitives
	case vpnreport.TypePPTP:
		return "pptp", "PPTP", pptpreport.PPTPPrimitives
	}
	return "", "", nil
}

// judgeWindows classifies the protocols and the key establishment methods of the types that are on.
func judgeWindows(vpn *vpnreport.Settings, c subject.Classifier, f subject.HostFindings) {
	for _, t := range typesOn(vpn) {
		if protocol, name, primitives := wholeProtocol(t); name != "" {
			verdict := c.Classify(protocol, name, primitives)
			f.Judge(vpnreport.PartVPNProtocol, name, verdict)
			f.Note(windowsFinding+"VPN protocol", name, layout.WithoutOwnName(verdict, primitives))
		}
		for _, group := range windowsGroups(t) {
			if len(group.Primitives) == 0 {
				continue // a number that Hordwise does not know
			}
			verdict := c.Classify(subject.ProtocolIKE, group.Name, group.Primitives)
			f.Judge(vpnreport.PartVPNKex, group.Name, verdict)
			f.Note(windowsFinding+t.Name+" key establishment", group.Name, verdict)
		}
	}
}

// drawWindows writes the server's part of the section: its types, then what those that are on
// allow.
func drawWindows(vpn *vpnreport.Settings, v *judgement.Report, r *machinereport.PQReadiness, d subject.Drawing) {
	server := vpn.WindowsServer
	d.Heading("WINDOWS VPN SERVER")
	d.Explain("This section lists the types of VPN that Windows' own VPN server (Routing and Remote Access) can offer, and whether traffic recorded today would stay secret from a future quantum computer. " +
		"It goes by the settings, which count from the next time that the service starts. " +
		"Only the protocols and key establishment are judged. Encryption is listed, but not judged.")
	running := "running"
	if !server.Running {
		running = "not running, but not disabled"
	}
	d.Table(4, [][]string{{"Service:", running}})
	d.Gap()
	rows := [][]string{}
	for _, t := range server.Types {
		row := []string{t.Name, "off", "", ""}
		if t.Enabled {
			row[1] = "on"
			if r != nil {
				if i := slices.IndexFunc(r.Parts, func(p machinereport.PQPart) bool {
					return p.Protocol == readinessProtocol && p.Name == windowsServerName && p.Item == t.Name
				}); i >= 0 {
					row[2], row[3] = d.AnswerText(r.Parts[i].PostQuantum), r.Parts[i].Why
				}
			}
		}
		rows = append(rows, row)
	}
	d.NamedTable(4, []string{"TYPE", "STATE", "POST-QUANTUM", "REASON"}, rows)

	policies, protocols, methods := [][]string{}, [][]string{}, [][]string{}
	for _, t := range typesOn(vpn) {
		if t.Name == vpnreport.TypeIKEv2 || t.Name == vpnreport.TypeL2TP {
			encryption, integrity := encryptionText(t.EncryptionLevel), "set by Windows"
			policy := "Windows' default"
			if t.CustomPolicy != nil {
				policy, encryption, integrity = "custom", t.CustomPolicy.Encryption, t.CustomPolicy.Integrity
			}
			policies = append(policies, []string{t.Name, policy, encryption, integrity})
		}
		if _, name, primitives := wholeProtocol(t); name != "" {
			protocols = append(protocols, []string{name, t.Name, d.VerdictCell(layout.WithoutOwnName(v.Of(vpnreport.PartVPNProtocol, name), primitives))})
		}
		for _, group := range windowsGroups(t) {
			cell := d.NotAssessed("")
			if len(group.Primitives) > 0 {
				cell = d.VerdictCell(layout.WithoutOwnName(v.Of(vpnreport.PartVPNKex, group.Name), group.Primitives))
			}
			methods = append(methods, []string{group.Name, t.Name, cell})
		}
	}
	for _, table := range []struct {
		columns []string
		rows    [][]string
	}{
		{[]string{"TYPE", "POLICY", "ENCRYPTION", "INTEGRITY"}, policies},
		{[]string{"PROTOCOL", "USED BY", d.VerdictColumn()}, protocols},
		{[]string{"KEY ESTABLISHMENT", "USED BY", d.VerdictColumn()}, methods},
	} {
		if len(table.rows) > 0 {
			d.Gap()
			d.NamedTable(4, table.columns, table.rows)
		}
	}
}

// encryptionText says what Windows' setting for the encryption level means.
func encryptionText(level string) string {
	switch level {
	case "":
		return "set by Windows"
	case "none":
		return "not allowed"
	case "maximum":
		return "required, at its strongest"
	}
	return level
}

// addWindowsToCBOM adds a protocol component for each type that is on. SSTP's algorithms are
// SChannel's, which has components of its own.
func addWindowsToCBOM(vpn *vpnreport.Settings, b subject.CBOM) {
	for _, t := range typesOn(vpn) {
		component := subject.ProtocolComponent{Ref: "protocol:windows-vpn:" + t.Name, Name: windowsServerName + ", " + t.Name, Kind: "other",
			Properties: []subject.Property{{Name: "hordwise:source", Value: "the registry"}}}
		if t.EncryptionLevel != "" {
			component.Properties = append(component.Properties, subject.Property{Name: "hordwise:encryption-level", Value: t.EncryptionLevel})
		}
		if p := t.CustomPolicy; p != nil {
			component.Properties = append(component.Properties, subject.Property{Name: "hordwise:custom-policy", Value: wording.List([]string{p.KeyEstablishment.Name, p.Encryption, p.Integrity})})
		}
		known := slices.DeleteFunc(windowsGroups(t), func(a ikereport.AlgorithmReport) bool { return len(a.Primitives) == 0 })
		component.Assets = ike.Assets("ke", subject.KeyEstablishment, known)
		switch t.Name {
		case vpnreport.TypeIKEv2:
			component.Kind, component.Version = "ike", "2"
			if len(known) > 0 {
				component.IKEv2 = &subject.IKETransforms{KeyEstablishment: known}
			}
		case vpnreport.TypeL2TP:
			component.Kind, component.Version = "ike", "1"
		}
		b.AddProtocol(component)
	}
}
