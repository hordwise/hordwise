// Package hostanswer says what a machine's post-quantum readiness answers
// mean in the three lines that head a report. The host report and the
// readiness report both use it, so they cannot disagree.
package hostanswer

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Summarise works out the summary lines for a host report, from the
// machine's post-quantum readiness answers (package judge/readiness). A machine
// is many programs rather than one connection, so its key exchange has words of
// its own, which combine the TLS, SSH and VPN answers (and those of any other
// subject whose answer is about recorded traffic): "PQ in all software", "PQ in
// some software" or "No PQ". The reason in brackets gives the answers it was
// worked out from, so a reader can find them in POST-QUANTUM READINESS further
// down.
func Summarise(subjects subject.Set, trust judgement.Trust, r *machinereport.PQReadiness) subject.Summary {
	if r == nil {
		// Reports saved before readiness existed have no answers.
		return judgement.UnknownSummary("this report has no readiness answers")
	}
	return trust.Summarise(keyEstablishment(subjects, r), proof(subjects, r))
}

// keyEstablishment words the first line.
func keyEstablishment(subjects subject.Set, r *machinereport.PQReadiness) judgement.Line {
	// Every protocol is named, so a reader sees that it was looked for: one
	// with nothing found says so, and does not count. Nor does one that this
	// scan cannot look for.
	answers, parts, names := []string{}, []string{}, []string{}
	for _, own := range subjects.HarvestNowAnswers() { // TLS, SSH, VPN and any like them
		if slices.Contains(r.NotChecked, own.Protocol) {
			parts = append(parts, own.Label+" not checked")
			continue
		}
		names = append(names, own.Label)
		answer := r.Answer(own.Protocol)
		if answer == "" || answer == machinereport.ReadyNone {
			parts = append(parts, "no "+own.Label+" found")
			continue
		}
		answers = append(answers, answer)
		parts = append(parts, own.Label+" "+machinereport.TopicWord(answer))
	}
	if len(answers) == 0 {
		last := len(names) - 1
		return judgement.Line{State: judgement.NoneFound, Reason: "no " + strings.Join(names[:last], ", ") + " or " + names[last] + " software"}
	}
	return judgement.Line{State: Word(answers...), Reason: strings.Join(parts, ", ")}
}

// Word gives the key exchange word for the answers of a machine, or of a
// container image, leaving out those for which nothing was found.
func Word(answers ...string) string {
	counted := slices.DeleteFunc(slices.Clone(answers), func(answer string) bool { return answer == "" || answer == machinereport.ReadyNone })
	switch {
	case len(counted) == 0:
		return judgement.NoneFound
	case allAre(counted, machinereport.ReadyYes):
		return judgement.PQInAll
	case slices.Contains(counted, machinereport.ReadyYes) || slices.Contains(counted, machinereport.ReadyPartly):
		return judgement.PQInSome
	case slices.Contains(counted, machinereport.ReadyNo):
		return judgement.NoPQ
	}
	return judgement.Unknown
}

// proof words that line, from the answers about the machine's own certificates
// and about its SSH servers' keys. Where the two differ, the reason gives each.
func proof(subjects subject.Set, r *machinereport.PQReadiness) judgement.Line {
	answers, parts := []string{}, []string{}
	kinds := subjects.ProofAnswers()
	slices.SortFunc(kinds, func(a, b subject.MachineAnswer) int { return strings.Compare(a.Label, b.Label) }) // certificates, then SSH keys
	for _, own := range kinds {
		if answer := r.Answer(own.Protocol); answer != "" && answer != machinereport.ReadyNone {
			answers = append(answers, answer)
			parts = append(parts, own.Label+": "+proofWord([]string{answer}))
		}
	}
	line := judgement.Line{State: proofWord(answers)}
	if len(answers) > 1 && !allAre(answers, answers[0]) {
		line.Reason = strings.Join(parts, ", ")
	}
	return line
}

// proofWord gives the word for the answers that were found.
func proofWord(answers []string) string {
	switch {
	case len(answers) == 0:
		return judgement.ProofNoneFound
	case allAre(answers, machinereport.ReadyYes):
		return judgement.ProofPostQuantum
	case slices.Contains(answers, machinereport.ReadyYes) || slices.Contains(answers, machinereport.ReadyPartly):
		return judgement.ProofSome
	case slices.Contains(answers, machinereport.ReadyNo):
		return judgement.ProofClassical
	}
	return judgement.Unknown
}

// allAre says whether every answer in the list is the given one.
func allAre(answers []string, want string) bool {
	for _, answer := range answers {
		if answer != want {
			return false
		}
	}
	return true
}
