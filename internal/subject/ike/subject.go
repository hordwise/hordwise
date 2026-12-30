// Package ike judges, summarises, draws and exports what was found of IKE servers and
// clients (see package subject): IKE is how IPsec VPNs set up their keys. Package
// scan/protocols/ike finds it.
package ike

// This file makes an IKE server a subject. An IKE client is one too
// (clientsubject.go), and shares Assets with it, as the VPN settings do.

import (
	"fmt"
	"slices"

	"github.com/dernspur/dernspur/internal/data/report/ikereport"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/netreport"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/subject/layout"
)

// Name is the subject's name: the key of its verdicts in the JSON, and
// the name a policy file gives its algorithm rules under.
const Name = netreport.ProtocolIKE

// Subject is IKE as a subject. It holds nothing: every method works on the
// report it is given.
type Subject struct{}

var (
	_ subject.Server      = Subject{}
	_ subject.OwnProtocol = Subject{}
	_ subject.Ranked      = Subject{}
)

func (Subject) Name() string { return Name }

func (Subject) Present(report *netreport.Service) bool { return report.IKE != nil }

// Its protocol, and the names that a policy can have rules for.

func (Subject) Protocol() string         { return Name }
func (Subject) AlgorithmNames() []string { return ikereport.AllAlgorithmNames() }

// BestFirst is the order the findings are listed in.
func (Subject) BestFirst() []string { return ikereport.BestFirst() }

// Judge classifies IKEv1 and every algorithm in the report.
func (Subject) Judge(report *netreport.Service, c subject.Classifier, f subject.ServerFindings) {
	ike := report.IKE
	if ike.IKEv1Detected {
		verdict := c.Classify(Name, "IKEv1", ikereport.IKEv1Primitives)
		f.Judge(ikereport.PartIKEv1, ikereport.IKEv1Item, verdict)
		f.Note("IKE version", "IKEv1", layout.WithoutOwnName(verdict, ikereport.IKEv1Primitives))
	}

	// The classical exchange is half of a hybrid only if one that is trusted
	// must go with it.
	keys := count(report.Trust, ike.PostQuantumKeyEstablishment, ike.KeyEstablishment)
	hybrid := ike.RequiresPostQuantum() && keys.Refused() == ""
	order := orderOf(ike, keys)

	for _, list := range []struct {
		use        string
		category   string
		part       string
		algorithms []ikereport.AlgorithmReport
	}{
		{keyEstablishmentUse(hybrid), "Key establishment", ikereport.PartKeyEstablishment, ike.KeyEstablishment},
		{subject.UseKeyEstablishment, "Post-quantum key establishment", ikereport.PartPostQuantumKeyEstablishment, ike.PostQuantumKeyEstablishment},
		{cipherUse(c, ike.Integrity), "Encryption", ikereport.PartEncryption, ike.Encryption},
		{"", "PRF", ikereport.PartPRF, ike.PRF},
		{"", "Integrity", ikereport.PartIntegrity, ike.Integrity},
		{subject.UseEndEntity, "Signature hash", ikereport.PartSignatureHash, ike.SignatureHashes},
	} {
		for i := range list.algorithms {
			a := &list.algorithms[i]
			verdict := classifyAlgorithm(c, order, list.use, a)
			f.Judge(list.part, a.Name, verdict)
			f.Note(list.category, a.Name, layout.WithoutOwnName(verdict, a.Primitives))
		}
	}
}

// classifyAlgorithm classifies an algorithm for a use. A key exchange that can be used
// without a post-quantum one may be a fallback, which order says (see
// subject.Fallback).
func classifyAlgorithm(c subject.Classifier, order subject.Fallback, use string, a *ikereport.AlgorithmReport) judgement.Verdict {
	if use == subject.UseKeyEstablishment {
		return order.Classify(c, Name, use, a.Name, a.Primitives)
	}
	return c.ClassifyAs(Name, use, a.Name, a.Primitives)
}

// keyEstablishmentUse gives the use for the classical key exchange of a proposal or
// server. If a post-quantum exchange must go with it (RFC 9370) the two
// together are a hybrid, so the classical one is judged as the classical half
// of a hybrid (see subject.UseHybridClassical). If the post-quantum one is
// optional, the classical one can be used alone and is judged so.
func keyEstablishmentUse(requiresPostQuantum bool) string {
	if requiresPostQuantum {
		return subject.UseHybridClassical
	}
	return subject.UseKeyEstablishment
}

// orderOf says whether a client that prefers ML-KEM gets it, from what the
// server chose when it was offered both (scan/protocols/ike/preference.go). keys are all the key
// exchanges it accepts.
func orderOf(ike *ikereport.Report, keys *subject.Tally) subject.Fallback {
	switch {
	case !keys.Any():
		return subject.NotFallback
	case keys.Refused() != "":
		// The check offered every ML-KEM size at once, so the one chosen may
		// be the one that is not trusted.
		return subject.FallbackUnknown
	case ike.RequiresPostQuantum():
		return subject.IsFallback
	case ike.PostQuantumPreferred == nil:
		return subject.FallbackUnknown
	case *ike.PostQuantumPreferred:
		return subject.IsFallback
	}
	return subject.NotFallback
}

// cipherUse gives the use to judge encryption algorithms under, from the
// integrity algorithms that can be chosen with them (subject.CipherUse).
func cipherUse(c subject.Classifier, integrity []ikereport.AlgorithmReport) string {
	verdicts := []judgement.Verdict{}
	for _, a := range integrity {
		verdicts = append(verdicts, c.ClassifyAs(Name, "", a.Name, a.Primitives))
	}
	return subject.CipherUse(verdicts)
}

// Summary works out the summary lines. A server is "PQ only" only if it
// requires ML-KEM and has IKEv1 off, as IKEv1 has none. The scan does not see
// the server's certificate: it is sent only to a client that has started to
// log in.
func (Subject) Summary(report *netreport.Service) subject.Summary {
	ike := report.IKE
	return report.Trust.Summarise(keyEstablishmentLine(ike, count(report.Trust, ike.PostQuantumKeyEstablishment, ike.KeyEstablishment)),
		judgement.Line{State: judgement.ProofNotChecked})
}

// noAnswerReason is why nothing is known of a server's key exchange. One that
// turned down every offer did answer, but what it would accept from a caller
// it knows cannot be told.
func noAnswerReason(ike *ikereport.Report) string {
	if ike.IKEv2Refused {
		return "it answered, but accepted nothing offered over IKEv2"
	}
	if ike.AskedOnlyForCookies() {
		return "it answered, but only to ask for a cookie"
	}
	return "no IKE answer"
}

// unansweredReason is for a server that answers IKEv2, but not the offers of
// ML-KEM: messages were lost, or it drops what it does not know.
const unansweredReason = "IKEv2 gave no answer to some post-quantum offers"

// keyEstablishmentLine words the first summary line.
func keyEstablishmentLine(ike *ikereport.Report, keys *subject.Tally) judgement.Line {
	accepted := keys.List()
	switch {
	case !keys.Any() && ike.IKEv2Supported && ike.PostQuantumUnanswered():
		return judgement.Line{State: judgement.Unknown, Reason: unansweredReason}
	case !keys.Any() && ike.IKEv2Supported:
		return judgement.Line{State: judgement.NoPQ, Reason: keys.Without("IKEv2 accepts no post-quantum key establishment")}
	case !keys.Any() && ike.IKEv1Detected:
		return judgement.Line{State: judgement.NoPQ, Reason: "IKEv1 has no post-quantum key establishment"}
	case !keys.Any():
		return judgement.Line{State: judgement.Unknown, Reason: noAnswerReason(ike)}
	case keys.Refused() != "":
		return judgement.Line{State: judgement.Unknown, Reason: "accepts " + accepted + "; also accepted: " + keys.Refused()}
	case ike.RequiresPostQuantum() && ike.IKEv1Detected:
		return judgement.Line{State: judgement.PQWithFallback, Reason: accepted + " required by IKEv2, but IKEv1 is still accepted"}
	case ike.RequiresPostQuantum():
		return judgement.Line{State: judgement.PQOnly, Reason: accepted + " required"}
	}
	return subject.KeyEstablishmentLine(keys, orderOf(ike, keys))
}

// count counts the key exchanges in the lists given.
func count(trust judgement.Trust, lists ...[]ikereport.AlgorithmReport) *subject.Tally {
	keys := subject.CountKeyEstablishmentMethods(trust)
	for _, list := range lists {
		for _, algorithm := range list {
			keys.Add(algorithm.Name, algorithm.Primitives)
		}
	}
	return keys
}

// Readiness answers from the key exchanges the server accepts.
func (Subject) Readiness(report *netreport.Service) subject.Answer {
	ike := report.IKE
	keys := count(report.Trust, ike.KeyEstablishment, ike.PostQuantumKeyEstablishment)
	switch {
	case keys.Any():
		return subject.Answer{Answer: machinereport.ReadyYes, Why: "IKEv2 accepts " + keys.List()}
	case ike.IKEv2Supported && ike.PostQuantumUnanswered():
		return subject.Answer{Answer: machinereport.ReadyUnknown, Why: unansweredReason}
	case ike.IKEv2Supported:
		return subject.Answer{Answer: machinereport.ReadyNo, Why: keys.Without("IKEv2 accepts no ML-KEM key establishment")}
	case ike.IKEv1Detected:
		return subject.Answer{Answer: machinereport.ReadyNo, Why: "only IKEv1, which has no post-quantum key establishment"}
	}
	return subject.Answer{Answer: machinereport.ReadyUnknown, Why: noAnswerReason(ike)}
}

// Draw writes every section of the IKE report, with the findings that
// matter most first.
func (Subject) Draw(report *netreport.Service, v *judgement.Report, _ subject.Verdicts, d subject.Drawing) {
	ike := report.IKE
	d.Summary(Subject{}.Summary(report))
	d.Findings(v, ike.Problems)

	layout.VersionsSection(d, "IKE", "the scan looked for", "IKEv2")
	ikev2 := d.YesNo(ike.IKEv2Supported)
	switch {
	case ike.IKEv2Refused:
		ikev2 = refusedAnswer("IKEv2")
	case ike.IKEv2Silent():
		ikev2 = "no answer"
	case ike.AskedOnlyForCookies():
		ikev2 = "not known. The server answered, but only to ask for a cookie."
	}
	d.Table(2, [][]string{
		{"IKEv2:", ikev2},
		{"IKEv1:", ikev1Answer(ike) + d.VerdictSuffix(layout.WithoutOwnName(v.Of(ikereport.PartIKEv1, ikereport.IKEv1Item), ikereport.IKEv1Primitives))},
	})

	// With nothing accepted over IKEv2 there is nothing to list, and "no" would claim
	// what the scan cannot know. PROTOCOL VERSIONS and PROBLEMS say what happened.
	if len(ike.KeyEstablishment) > 0 || len(ike.PostQuantumKeyEstablishment) > 0 || len(ike.Encryption) > 0 || ike.ServerChoice != nil {
		drawIKEv2(ike, v, d)
	}

	d.Problems(ike.Problems)
	d.Notes(ike.Notes, v)
}

// refusedAnswer is for a version of IKE that the server answered in without
// accepting anything, which does not tell whether it is switched on.
func refusedAnswer(version string) string {
	return "not known. The server answered, but accepted nothing offered. " + version + " may be switched off, or may use other algorithms."
}

// ikev1Answer says whether the server accepts IKEv1. The report's own sentence, which
// the JSON has, would repeat the name of the row.
func ikev1Answer(ike *ikereport.Report) string {
	switch {
	case ike.IKEv1Detected:
		return "yes"
	case ike.IKEv1 == ikereport.IKEv1Refused:
		return refusedAnswer("IKEv1")
	}
	return ike.IKEv1
}

// noFullOffer takes the place of what only the answer to the full offer tells.
const noFullOffer = "Not known, as the server did not accept the full offer, or did not answer it. See the PROBLEMS section below."

// drawIKEv2 writes the sections on what the server accepted over IKEv2.
func drawIKEv2(ike *ikereport.Report, v *judgement.Report, d subject.Drawing) {
	// The post-quantum exchange is listed first, as the best comes first
	// in the other reports.
	d.Section("KEY ESTABLISHMENT", "")
	d.Note("IKEv2 agrees its first keys in one exchange. A second exchange can then add post-quantum key establishment.")
	if ike.AcceptsMLKEM() {
		d.Note(requiredSentence(ike.PostQuantumRequired))
		if chosen := ike.PostQuantumPreferred; chosen != nil {
			d.Note(chosenSentence(*chosen))
		}
		d.Note("These are the settings for a client that the server does not know. It may use different ones for the VPN's own users.")
	}
	d.Note("The tables are in Dernspur's own order, best first.")
	d.Subheading("Additional key establishment (post-quantum)")
	d.NamedTable(4, layout.AlgorithmColumns(d), layout.IKEAlgorithmRows(d, ike.PostQuantumKeyEstablishment, v, ikereport.PartPostQuantumKeyEstablishment))
	d.Subheading("First key establishment")
	d.NamedTable(4, layout.AlgorithmColumns(d), layout.IKEAlgorithmRows(d, ike.KeyEstablishment, v, ikereport.PartKeyEstablishment))
	layout.IKEAlgorithmSection(d, "ENCRYPTION", ike.Encryption, v, ikereport.PartEncryption)
	layout.IKEAlgorithmSection(d, "KEY DERIVATION (PRF)", ike.PRF, v, ikereport.PartPRF)
	layout.IKEAlgorithmSection(d, "INTEGRITY (MAC)", ike.Integrity, v, ikereport.PartIntegrity)

	d.Section("AUTHENTICATION", "")
	if ike.ServerChoice == nil {
		d.Note(noFullOffer)
	} else {
		rows := [][]string{{"Server asks for certificates:", d.YesNo(ike.CertificateRequested)}}
		if ike.CertificateRequested {
			rows = append(rows, []string{"Certificate authorities named:", fmt.Sprint(ike.CertificateAuthoritiesRequested)})
		}
		d.Table(2, rows)
		d.Subheading("Signature hash algorithms")
		d.NamedTable(4, layout.AlgorithmColumns(d), layout.IKEAlgorithmRows(d, bestFirst(ike.SignatureHashes), v, ikereport.PartSignatureHash))
	}

	if ike.ServerChoice == nil {
		d.Section("SERVER'S CHOICE", noFullOffer) // and not that "the server picked these"
	} else {
		d.Section("SERVER'S CHOICE", "")
		c := ike.ServerChoice
		d.Table(2, [][]string{
			{"Encryption:", c.Encryption},
			{"PRF:", c.PRF},
			{"Integrity:", d.NoneIfEmpty(c.Integrity)},
			{"Key establishment:", c.KeyEstablishment},
		})
	}

	d.Section("FEATURES ANNOUNCED", "")
	switch {
	case ike.ServerChoice == nil:
		d.Note(noFullOffer)
	case len(ike.Features) == 0:
		d.Note("None were found.")
	}
	for _, feature := range ike.Features {
		d.Bullet(feature)
	}
}

// bestFirst is a list in the order of the report's other tables. The scanner offers the
// other algorithms best first, but a server names its signature hashes in any order.
func bestFirst(algorithms []ikereport.AlgorithmReport) []ikereport.AlgorithmReport {
	names := ikereport.BestFirst()
	place := func(a ikereport.AlgorithmReport) int {
		if at := slices.Index(names, a.Name); at >= 0 {
			return at
		}
		return len(names) // one it does not know goes last
	}
	sorted := slices.Clone(algorithms)
	slices.SortStableFunc(sorted, func(a, b ikereport.AlgorithmReport) int { return place(a) - place(b) })
	return sorted
}

// requiredSentence says whether the server insists on ML-KEM, or nil for not known.
func requiredSentence(required *bool) string {
	switch {
	case required == nil:
		return "Dernspur could not tell whether clients can connect without ML-KEM."
	case *required:
		return "Clients cannot connect without ML-KEM."
	}
	return "Clients can connect without ML-KEM."
}

// chosenSentence says whether a client that prefers ML-KEM gets it.
func chosenSentence(chosen bool) string {
	if chosen {
		return "ML-KEM is chosen if the client prefers it."
	}
	return "ML-KEM is not chosen, even if the client prefers it."
}

// AddToCBOM adds a protocol component for IKEv2 (if supported), listing
// the accepted algorithms by transform type, and one for IKEv1 if
// detected.
func (Subject) AddToCBOM(report *netreport.Service, b subject.CBOM) {
	ike := report.IKE
	if ike.IKEv2Supported {
		properties := []subject.Property{{Name: "dernspur:certificate-requested", Value: fmt.Sprint(ike.CertificateRequested)}}
		if c := ike.ServerChoice; c != nil {
			choice := fmt.Sprintf("encryption %s, PRF %s, key establishment %s", c.Encryption, c.PRF, c.KeyEstablishment)
			if c.Integrity != "" {
				choice += ", integrity " + c.Integrity
			}
			properties = append(properties, subject.Property{Name: "dernspur:server-choice", Value: choice})
		}
		for _, answer := range []struct {
			name  string
			value *bool
		}{
			{"dernspur:post-quantum-required", ike.PostQuantumRequired},
			{"dernspur:post-quantum-chosen-when-offered-first", ike.PostQuantumPreferred},
		} {
			if answer.value == nil {
				continue // not known
			}
			value := "no"
			if *answer.value {
				value = "yes"
			}
			properties = append(properties, subject.Property{Name: answer.name, Value: value})
		}
		for _, feature := range ike.Features {
			properties = append(properties, subject.Property{Name: "dernspur:ike-feature", Value: feature})
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:        "protocol:IKEv2",
			Name:       "IKEv2",
			Kind:       "ike",
			Version:    "2",
			Properties: properties,
			IKEv2: &subject.IKETransforms{
				Encryption: ike.Encryption, PRF: ike.PRF, Integrity: ike.Integrity,
				KeyEstablishment: ike.KeyEstablishment, Additional: ike.PostQuantumKeyEstablishment,
			},
			Assets: Assets("signature-hash", subject.Hash, ike.SignatureHashes), // the protocol points at these
		})
	}
	if ike.IKEv1Detected {
		b.AddProtocol(subject.ProtocolComponent{
			Ref:         "protocol:IKEv1",
			Name:        "IKEv1",
			Description: ike.IKEv1,
			Kind:        "ike",
			Version:     "1",
		})
	}
	b.AddNotes(ike.Notes, ike.Problems)
}

// Assets gives an algorithm for each IKE algorithm of one transform type
// ("ke", "signature-hash" ...), with the number IKE gives it. The type is
// part of the reference, because the same name can appear under more than
// one type with a different number.
func Assets(kind string, role subject.Role, algorithms []ikereport.AlgorithmReport) []subject.Asset {
	var assets []subject.Asset
	for _, a := range algorithms {
		assets = append(assets, subject.Algorithm{
			Ref: "algorithm:ike-" + kind + ":" + a.Name, Name: a.Name, Role: role,
			Primitives: a.Primitives, ID: fmt.Sprint(a.ID),
		})
	}
	return assets
}
