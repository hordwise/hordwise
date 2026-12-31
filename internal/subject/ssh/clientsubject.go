package ssh

// This file makes SSH a subject for clients (see subject.Client): an SSH
// client that connects in listening mode. Reading what the client sends is
// done by package scan/protocols/ssh. It shares its judging, drawing and CBOM
// pieces with the server (JudgeSymmetric, SymmetricAssets, KeyEstablishmentAnswer,
// layout).

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/layout"
)

// ClientSubject is an SSH client as a subject. It holds nothing.
type ClientSubject struct{}

var (
	_ subject.Client = ClientSubject{}
	_ subject.Ranked = ClientSubject{}
)

func (ClientSubject) Name() string { return Name }

func (ClientSubject) Present(report *netreport.Client) bool { return report.SSH != nil }

// BestFirst is the order the findings are listed in.
func (ClientSubject) BestFirst() []string { return sshreport.BestFirst() }

// Judge classifies everything the client offered.
func (ClientSubject) Judge(report *netreport.Client, c subject.Classifier, f subject.Findings) {
	ssh := report.SSH
	// The client's order decides which method is used.
	fallback := subject.FallbackInOrder(c, Name, exchanges(ssh.KeyEstablishment))
	for i := range ssh.KeyEstablishment {
		a := &ssh.KeyEstablishment[i]
		verdict := fallback.Classify(c, Name, subject.UseKeyEstablishment, a.Name, a.Primitives)
		f.Judge(sshreport.PartKeyEstablishment, a.Name, verdict)
		f.Note("Key establishment", a.Name, verdict)
	}
	for i := range ssh.HostKeyAlgorithms {
		a := &ssh.HostKeyAlgorithms[i]
		verdict := c.ClassifyAs(Name, subject.UseEndEntity, a.Name, a.Primitives)
		f.Judge(sshreport.PartHostKeyAlgorithm, a.Name, verdict)
		f.Note("Host key algorithm", a.Name, verdict)
	}
	JudgeSymmetric(c, f, ssh.Encryption, ssh.MAC)
}

// Summary works out the summary lines for an SSH client.
func (ClientSubject) Summary(report *netreport.Client) subject.Summary {
	ssh := report.SSH
	keys, hostKeys := count(report.Trust, ssh.KeyEstablishment, ssh.HostKeyAlgorithms)
	for _, cipher := range ssh.Encryption {
		keys.AddProtection(cipher.Primitives)
	}
	line := keyEstablishmentLine(subject.ClientKeyEstablishmentLine, keys, keys.InOrder(), len(ssh.KeyEstablishment), "no post-quantum key establishment offered")
	if len(ssh.KeyEstablishment) == 0 {
		switch {
		case onlyVersion1(ssh.Problems):
			line.Reason = version1Reason
		case slices.Contains(ssh.Problems, sshreport.ClientSentOthers):
			line.Reason = "the client did not send an SSH greeting"
		case slices.Contains(ssh.Problems, sshreport.ClientClosed), slices.Contains(ssh.Problems, sshreport.ClientSilent):
			line.Reason = "the client sent nothing"
		}
	}
	return report.Trust.Summarise(line, subject.ClientProof(hostKeys, "host keys"))
}

// Readiness answers from the key exchange list the client offered, and
// names the client by its banner.
func (ClientSubject) Readiness(report *netreport.Client) subject.Answer {
	answer := KeyEstablishmentAnswer(report.Trust, report.SSH.KeyEstablishment)
	answer.Service = "SSH " + strings.TrimPrefix(report.SSH.ClientBanner, "SSH-2.0-")
	return answer
}

// Draw writes every section of an SSH client report, in the same order and
// under the same names as an SSH server report.
func (s ClientSubject) Draw(report *netreport.Client, v *judgement.Report, d subject.Drawing) {
	ssh := report.SSH
	d.Gap()
	d.Table(0, [][]string{{"Client banner:", d.NoneIfEmpty(ssh.ClientBanner)}})
	d.Summary(s.Summary(report))
	d.Findings(v, ssh.Problems)

	d.Section("KEY ESTABLISHMENT", "")
	d.Note(orderNote)
	layout.SSHKeyEstablishment(d, ssh.KeyEstablishment, v)

	layout.SSHSymmetric(d, ssh.Encryption, ssh.MAC, v, orderNote)

	d.Section("HOST KEY ALGORITHMS", "This section lists the signature algorithms that the client accepts as proof of a server's identity.")
	d.Note(orderNote)
	layout.SSHHostKeyAlgorithms(d, ssh.HostKeyAlgorithms, v)

	d.Section("PROTOCOL FEATURES SIGNALLED", "")
	layout.SSHFeatures(d, ssh.ExtensionMarkers)

	d.Problems(ssh.Problems)
	d.Notes(ssh.Notes, v)
}

// orderNote says, under a list, that it is in the client's order, which decides what an
// SSH connection uses.
const orderNote = "The client sent this list in its own order of preference. The connection uses the first one that the server also supports."

// AddToCBOM adds one protocol component for SSH, pointing at the key
// exchange methods and host key algorithms the client offered.
func (ClientSubject) AddToCBOM(report *netreport.Client, b subject.CBOM) {
	ssh := report.SSH
	description := "SSH client"
	if ssh.ClientBanner != "" {
		description += " " + ssh.ClientBanner
	}
	b.DescribeClient(description, nil)

	var assets []subject.Asset
	for _, kex := range ssh.KeyEstablishment {
		assets = append(assets, subject.Algorithm{Name: kex.Name, Role: subject.KeyEstablishment, Primitives: kex.Primitives})
	}
	for _, a := range ssh.HostKeyAlgorithms {
		assets = append(assets, subject.Algorithm{Name: a.Name, Role: subject.Signature, Primitives: a.Primitives})
	}
	symmetric, symmetricProperties := SymmetricAssets(ssh.Encryption, ssh.MAC, ssh.Compression)

	properties := []subject.Property{{Name: "hordwise:role", Value: "client"}, {Name: "hordwise:client-banner", Value: ssh.ClientBanner}}
	for _, marker := range ssh.ExtensionMarkers {
		properties = append(properties, subject.Property{Name: "hordwise:ssh-feature", Value: marker.Name + ": " + marker.Description})
	}
	properties = append(properties, symmetricProperties...)

	version := Version(ssh.ClientBanner)
	b.AddProtocol(subject.ProtocolComponent{
		Ref:        "protocol:SSH " + version,
		Name:       "SSH " + version + " (offered by the client)",
		Kind:       "ssh",
		Version:    version,
		Properties: properties,
		Assets:     append(assets, symmetric...),
	})
	b.AddNotes(ssh.Notes, ssh.Problems)
}
