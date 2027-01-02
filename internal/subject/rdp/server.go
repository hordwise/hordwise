// Package rdp is Remote Desktop as a subject (see package subject), for the encryption that it has
// of its own, from before it used TLS. This file is a server found by a network scan, and machine.go
// what the settings of a Windows machine allow.
//
// A server that refuses that encryption is an ordinary TLS service, which the TLS subject covers. One
// that accepts it may accept TLS as well, and the client chooses. The report then shows each in a part
// of its own, as SQL Server's does, and the TLS subject steps aside (see subject.Embedding).
package rdp

import (
	"strconv"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/rdpreport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/judge/tlsanswer"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/tls"
)

// Name is the subject's name: the key of its verdicts in the JSON, and the protocol's name in a
// policy file.
const Name = "rdp"

// Server is a Remote Desktop server as a subject. It holds nothing: every method works on the report
// it is given.
type Server struct{}

var (
	_ subject.Server      = Server{}
	_ subject.Embedding   = Server{}
	_ subject.OwnProtocol = Server{}
)

func (Server) Name() string { return Name }

func (Server) Present(report *netreport.Service) bool { return report.RDP != nil }

// Embeds: the TLS report is drawn and added to the CBOM by this subject.
func (Server) Embeds() []string { return []string{tls.Name} }

// Its protocol, and the names that a policy can have rules for.

func (Server) Protocol() string         { return Name }
func (Server) AlgorithmNames() []string { return rdpreport.AllAlgorithmNames() }

// Judge classifies each cipher, and how the client sends the secret that the keys come from.
func (Server) Judge(report *netreport.Service, c subject.Classifier, f subject.ServerFindings) {
	rdp := report.RDP
	if rdpreport.Encrypts(rdp.Ciphers) {
		verdict := judgeKeyTransport(int(rdp.RSAKeyBits), c)
		f.Judge(rdpreport.PartKeyTransport, rdpreport.KeyTransport, verdict)
		f.Note("Key establishment", rdpreport.KeyTransport, verdict)
	}
	for _, cipher := range rdp.Ciphers {
		if verdict, judged := judgeCipher(cipher, c); judged {
			f.Judge(rdpreport.PartCipher, cipher.Name, verdict)
			f.Note("Cipher", cipher.Name, verdict)
		}
	}
}

func judgeKeyTransport(bits int, c subject.Classifier) judgement.Verdict {
	return c.ClassifyAs(Name, subject.UseKeyEstablishment, rdpreport.KeyTransport, rdpreport.KeyPrimitives(bits))
}

// judgeCipher leaves out the lack of encryption, which has no cryptography to judge, unless the
// policy has a rule for its name.
func judgeCipher(cipher settingreport.Algorithm, c subject.Classifier) (verdict judgement.Verdict, judged bool) {
	verdict = c.Classify(Name, cipher.Name, cipher.Primitives)
	return verdict, len(cipher.Primitives) > 0 || verdict.Classification != judgement.NotCovered
}

// noPQ is why Remote Desktop without TLS is not ready.
func noPQ(rdp *rdpreport.Report) string {
	if len(rdp.Ciphers) > 0 && !rdpreport.Encrypts(rdp.Ciphers) {
		return "the server accepts connections without encryption"
	}
	return "Remote Desktop's own encryption has no post-quantum key establishment"
}

// Summary counts Remote Desktop's own encryption as another way in beside the TLS, if there is TLS.
func (Server) Summary(report *netreport.Service) subject.Summary {
	if report.TLS == nil {
		return ownSummary(report)
	}
	others := [][]string{}
	for _, cipher := range report.RDP.Ciphers {
		if len(cipher.Primitives) == 0 {
			others = append(others, []string{"NULL-cipher"}) // as TLS calls it
			continue
		}
		others = append(others, append(rdpreport.KeyPrimitives(0), cipher.Primitives...))
	}
	return tlsanswer.SummariseWith(report.Trust, report.TLS, others)
}

func ownSummary(report *netreport.Service) subject.Summary {
	return report.Trust.Summarise(judgement.Line{State: judgement.NoPQ, Reason: noPQ(report.RDP)}, judgement.Line{})
}

// Readiness is at best "partly", as a client may choose Remote Desktop's own encryption.
func (Server) Readiness(report *netreport.Service) subject.Answer {
	if report.TLS == nil {
		return subject.Answer{Answer: machinereport.ReadyNo, Why: noPQ(report.RDP)}
	}
	answer := tlsanswer.Answer(report.Trust, report.TLS)
	if answer.Answer == machinereport.ReadyYes {
		return subject.Answer{Answer: machinereport.ReadyPartly, Why: answer.Why + ", but also accepts connections without TLS"}
	}
	return answer
}

// Draw writes what there is with TLS and without it, each under a banner that says which it is if there are two.
func (s Server) Draw(report *netreport.Service, v *judgement.Report, all subject.Verdicts, d subject.Drawing) {
	if report.TLS != nil {
		d.Gap()
		d.Note("This server accepts connections with TLS and without it, and the client chooses which. This report covers each in its own part.")
		d.Banner("REMOTE DESKTOP WITH TLS", "Remote Desktop with TLS")
		tls.DrawReport(d, report.TLS, all.Of(tls.Name), tlsanswer.Summarise(report.Trust, report.TLS))
		d.Banner("REMOTE DESKTOP WITHOUT TLS", "Remote Desktop without TLS")
	}
	rdp := report.RDP
	d.Summary(ownSummary(report))
	d.Findings(v, rdp.Problems)
	if rdpreport.Encrypts(rdp.Ciphers) {
		d.Section("KEY ESTABLISHMENT", "This section shows how the client and the server agree their encryption keys. "+
			"The client makes up a secret, and sends it encrypted with the server's RSA key. Anyone who later breaks that key can read a recording of the session.")
		size := "not known"
		if rdp.RSAKeyBits > 0 {
			size = strconv.Itoa(int(rdp.RSAKeyBits)) + " bits"
		}
		d.NamedTable(2, []string{"NAME", "KEY SIZE", d.VerdictColumn()}, [][]string{{rdpreport.KeyTransport, size, d.VerdictCell(v.Of(rdpreport.PartKeyTransport, rdpreport.KeyTransport))}})
	}
	if len(rdp.Ciphers) > 0 {
		d.Section("CIPHERS", "This section lists the ciphers that the server accepts in place of TLS.")
		drawCiphers(2, rdp.Ciphers, v, d)
	}
	d.Problems(rdp.Problems)
	d.Notes(rdp.Notes, v)
}

// drawCiphers writes the table that both kinds of report have.
func drawCiphers(indent int, ciphers []settingreport.Algorithm, v *judgement.Report, d subject.Drawing) {
	rows := [][]string{}
	for _, cipher := range ciphers {
		verdict := d.NotAssessed("no cryptography")
		if judged := v.Of(rdpreport.PartCipher, cipher.Name); judged.Classification != "" {
			verdict = d.VerdictCell(judged)
		}
		rows = append(rows, []string{cipher.Name, verdict})
	}
	d.NamedTable(indent, []string{"CIPHER", d.VerdictColumn()}, rows)
}

// AddToCBOM adds a component for Remote Desktop's own encryption, and those of the TLS report if there
// is one.
func (Server) AddToCBOM(report *netreport.Service, b subject.CBOM) {
	b.AddProtocol(component("protocol:rdp", "Remote Desktop's own encryption", report.RDP.Ciphers, int(report.RDP.RSAKeyBits)))
	b.AddNotes(report.RDP.Notes, report.RDP.Problems)
	if report.TLS != nil {
		b.AddTLS(report.TLS, subject.TLSMode{})
		b.AddNotes(report.TLS.Notes, report.TLS.Problems)
	}
}

// component is the CBOM's component for the encryption, which points at its algorithms.
func component(ref, name string, ciphers []settingreport.Algorithm, keyBits int) subject.ProtocolComponent {
	assets := []subject.Asset{}
	properties := []subject.Property{}
	if rdpreport.Encrypts(ciphers) {
		key := "RSA (Remote Desktop)"
		if keyBits > 0 {
			key = "RSA-" + strconv.Itoa(keyBits) + " (Remote Desktop)"
		}
		assets = append(assets, subject.Algorithm{Ref: "algorithm:rdp:" + key, Name: key, Role: subject.KeyEstablishment, Primitives: rdpreport.KeyPrimitives(keyBits)})
	}
	for _, cipher := range ciphers {
		properties = append(properties, subject.Property{Name: "hordwise:rdp-cipher", Value: cipher.Name})
		if len(cipher.Primitives) > 0 {
			assets = append(assets, subject.Algorithm{Name: cipher.Name, Role: subject.Encryption, Primitives: cipher.Primitives})
		}
	}
	return subject.ProtocolComponent{Ref: ref, Name: name, Kind: "other", Properties: properties, Assets: assets}
}
