package output

// This file writes "How to read this report": what the answers at the top of
// a report mean. A web page folds it away under the report's details. The
// readiness report has it as text and Markdown too, as its last section, where it
// does not push the answers off the screen.
//
// It is laid out to be looked things up in, not read through: a heading for
// each answer, a sentence on what the answer is about, and a table of the
// words it can have.

import (
	"fmt"
	"html"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
)

// guidePart is one heading of the explanation, with its sentences and the
// answers it explains.
type guidePart struct {
	heading string
	text    string
	tables  []guideTable
}

// guideTable is the answers that one kind of thing can have. whose says which
// kind, and is "" where there is only one table, which needs no name.
type guideTable struct {
	whose string
	words []guideWord
}

// guideWord is one answer and its meaning. The level is its colour.
type guideWord struct{ level, word, meaning string }

// guideFor says whose answers an explanation is for: a server's or client's, a
// machine's, or both, as in a readiness report.
type guideFor struct {
	servers, machines bool
	refusesClassical  bool // the policy does, which makes a classical certificate red
}

// tables gives the tables an explanation needs, out of the servers' and the
// machines'. With both, each says whose it is: a machine has many programs, so its
// answers count them, and look out of place among a server's.
func (of guideFor) tables(server []guideWord, machines string, machine []guideWord) []guideTable {
	switch {
	case of.servers && of.machines:
		return []guideTable{{"A single service or client", server}, {machines, machine}}
	case of.machines:
		return []guideTable{{"", machine}}
	}
	return []guideTable{{"", server}}
}

// guide is the explanation, in the order of the answers it explains.
func guide(of guideFor) []guidePart {
	unknown := guideAnswer(judgement.Unknown, "could not be determined")
	readiness := []guideWord{
		guideAnswer(judgement.Ready, "post-quantum key establishment is used whenever both sides support it, and authentication meets the policy"),
		guideAnswer(judgement.CertificateNotReady, "post-quantum key establishment is used whenever both sides support it, but authentication is a future risk, as a quantum computer could forge a classical certificate or SSH key"),
		// Its colour is that of the key exchange (statusLevel); red is the worst.
		{levelBad, judgement.KeyEstablishmentNotReady, "key establishment is a security risk today, as any traffic recorded now could be decrypted later by a future quantum computer. Authentication may be a risk too"},
		guideAnswer(judgement.Unknown, "at least one of the two answers could not be determined, and the result depends on it"),
	}
	if of.servers {
		readiness = append(readiness, guideWord{levelUnknown, judgement.NotApplicable, "there is no key establishment to judge"})
	}
	if of.machines {
		readiness = append(readiness, guideWord{levelUnknown, judgement.NoneFound, "the machine has no TLS, SSH or VPN software to judge"})
	}
	proof := []guideWord{
		guideAnswer(judgement.ProofPostQuantum, "only post-quantum certificates or host keys are used"),
		guideAnswer(judgement.ProofBoth, "both post-quantum and classical certificates or host keys are used"),
		of.proof(judgement.ProofClassical, "only classical certificates or host keys are used, as is usual today. Whether this is acceptable depends on the policy"),
		{levelUnknown, judgement.ProofNotChecked, "the scan cannot see the certificate, as with an IPsec VPN"},
	}
	if of.servers && of.machines { // the overview, which alone lists protocols that have no such answer
		proof = append(proof, guideWord{levelUnknown, judgement.ProofNotUsed, "the protocol has no certificates or SSH keys"})
	}
	proof = append(proof, unknown)
	return []guidePart{
		{heading: "Key establishment",
			text: "Key establishment is how two parties agree their encryption keys. " +
				"Traffic protected only by classical key establishment can be harvested (recorded) now, and decrypted later by a future quantum computer. " +
				"Post-quantum (PQ) key establishment protects traffic from these Harvest Now, Decrypt Later (HNDL) attacks.",
			tables: of.tables([]guideWord{
				guideAnswer(judgement.PQOnly, "only post-quantum key establishment is accepted"),
				guideAnswer(judgement.PQWithFallback, "post-quantum if both sides support it, otherwise classical key establishment is used"),
				guideAnswer(judgement.ClassicalPreferred, "classical key establishment is preferred over post-quantum"),
				guideAnswer(judgement.EncryptionOptional, "unencrypted connections are accepted, which anyone can read today"),
				guideAnswer(judgement.NoPQ, "post-quantum key establishment is not supported, only classical"),
				{levelUnknown, judgement.NotApplicable, "the protocol has no public-key cryptography of its own, as with SMB file sharing"},
				unknown,
			}, "A machine or container image, which may contain many programs and libraries", []guideWord{
				guideAnswer(judgement.PQInAll, "all TLS, SSH and VPN software supports post-quantum key establishment, and is set up to use it"),
				guideAnswer(judgement.PQInSome, "some of the software supports post-quantum key establishment and is set up to use it, but not all"),
				guideAnswer(judgement.NoPQ, "none of the software both supports post-quantum key establishment and is set up to use it"),
				{levelUnknown, judgement.NoneFound, "no TLS, SSH or VPN software was found"},
				unknown,
			})},
		{heading: judgement.AuthenticationLabel,
			text: "Authentication is how a party proves its identity, using a certificate or SSH key. A classical one could be forged by a future quantum computer. " +
				"This is a future risk: it does not put today's traffic at risk of Harvest Now, Decrypt Later attacks.",
			// The readiness report draws "Not checked" and "None found" in grey.
			tables: of.tables(proof, "A machine, which may have many certificates and SSH servers", []guideWord{
				guideAnswer(judgement.ProofPostQuantum, "all the machine's own certificates are post-quantum, and every SSH server supports post-quantum host keys and login keys"),
				of.proof(judgement.ProofSome, "some of the machine's own certificates and SSH keys are post-quantum, but not all"),
				of.proof(judgement.ProofClassical, "none of the machine's own certificates and SSH keys are post-quantum. Whether this is acceptable depends on the policy"),
				{levelUnknown, judgement.ProofNoneFound, "the machine has no certificates of its own, and no SSH server"},
				unknown,
			})},
		{heading: judgement.StatusLabel,
			text: "PQ readiness combines the two answers above, judged by the policy named at the top of the report. " +
				"A scan cannot see everything that affects a risk, which is why each one should be considered in its own context. For example, the traffic may stay on a private link, or already be inside a post-quantum VPN.",
			tables: []guideTable{{"", readiness}}},
		{heading: "Policy",
			text: "A policy is the set of rules that decides which cryptography is acceptable. " +
				"It covers key establishment, authentication, ciphers, hashes and protocol versions. " +
				"Hordwise has two policies built in. The standard policy accepts the future risk of classical certificates and SSH keys for now, " +
				"as post-quantum ones are not yet widely available. It also accepts TLS 1.2 as a fallback, but only where TLS 1.3 with post-quantum key establishment is used whenever both sides support it. The strict policy accepts neither. " +
				"An organisation can also write its own, to match the risks it is willing to accept."},
	}
}

// guideAnswer is an answer in the colour it has everywhere else.
func guideAnswer(word, meaning string) guideWord {
	return guideWord{summaryLevel(word), word, meaning}
}

// proof is guideAnswer for an authentication word, whose colour depends on the policy.
func (of guideFor) proof(word, meaning string) guideWord {
	return guideWord{proofLevel(word, of.refusesClassical), word, meaning}
}

// writeHowToRead writes the explanation on a web page, folded away under the
// report's details. A report in a card has none: the page has one at its top.
// Two parts are only true of a web page: the colours, which come first because
// the tables after them are coloured, and the toolbar, which comes last.
func writeHowToRead(text *document, of guideFor) {
	if text.combined {
		return
	}
	closeList(text)
	fmt.Fprintln(text, `<details class="facts guide"><summary>How to read this report</summary>`)
	colours := guidePart{heading: "Colours",
		text: "Colours show whether the cryptography of a service, client or machine needs attention. Green means that there is nothing more to do. Amber means that it is a lower risk, which the policy may accept for now. " +
			"Red means that it is a security risk that the policy does not accept. It should be assessed. Grey means that the scan could not tell, or found nothing to judge."}
	search := guidePart{heading: "Search",
		text: "Search shows only the rows that contain the words you type. The menus beside it choose rows by their answers, " +
			"and the contents list jumps to a section."}
	parts := append([]guidePart{colours}, guide(of)...)
	parts = append(parts, search)
	for _, part := range parts {
		fmt.Fprintf(text, "<p class=\"label\"><strong>%s</strong></p>\n<p>%s</p>\n", html.EscapeString(part.heading), htmlText(part.text))
		for _, answers := range part.tables {
			if answers.whose != "" {
				fmt.Fprintf(text, "<p class=\"whose\">%s</p>\n", html.EscapeString(answers.whose))
			}
			fmt.Fprintln(text, "<table>")
			for _, word := range answers.words {
				fmt.Fprintf(text, "<tr><th scope=\"row\">%s</th><td>%s</td></tr>\n", htmlText(markVerdict(word.level, word.word)), htmlText(word.meaning))
			}
			fmt.Fprintln(text, "</table>")
		}
	}
	fmt.Fprintln(text, "</details>")
}

// writePlainHowToRead writes the explanation in a text or Markdown report.
func writePlainHowToRead(text *document, of guideFor) {
	heading(text, "HOW TO READ THIS REPORT")
	for _, part := range guide(of) {
		if text.markdown {
			fmt.Fprintf(text, "\n**%s**\n", part.heading)
		} else {
			startBlock(text, blockSubheading)
			ruled(text, 2, part.heading)
		}
		noteAt(text, 4, part.text)
		for _, answers := range part.tables {
			fmt.Fprintln(text)
			if answers.whose != "" {
				noteAt(text, 4, answers.whose+":")
			}
			rows := make([][]string, len(answers.words))
			for i, word := range answers.words {
				rows[i] = []string{word.word + ":", word.meaning}
			}
			table(text, 6, rows)
		}
	}
}
