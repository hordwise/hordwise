package subject

import (
	"slices"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/netreport"
)

// madeUpHost has only the method the set asks for.
type madeUpHost struct {
	Host
	answer MachineAnswer
}

func (h madeUpHost) ReadinessAnswer() MachineAnswer { return h.answer }

// TestAnswersCounted: which of the machine's answers count, and their order.
func TestAnswersCounted(t *testing.T) {
	set := Set{Hosts: []Host{
		madeUpHost{answer: MachineAnswer{}},
		madeUpHost{answer: MachineAnswer{HarvestNow: true}}, // no protocol, so no answer
		madeUpHost{answer: MachineAnswer{Protocol: "disks"}},
		madeUpHost{answer: MachineAnswer{Protocol: "TLS", HarvestNow: true, FromStacks: true}},
		madeUpHost{answer: MachineAnswer{Protocol: "certificates", HarvestNow: true, Proof: true}},
		madeUpHost{answer: MachineAnswer{Protocol: "VPN", HarvestNow: true}},
	}}
	names := func(answers []MachineAnswer) []string {
		found := []string{}
		for _, answer := range answers {
			found = append(found, answer.Protocol)
		}
		return found
	}
	if got := names(set.HarvestNowAnswers()); !slices.Equal(got, []string{"TLS", "VPN"}) {
		t.Errorf("harvest now: %q", got)
	}
	if got := names(set.MachineAnswers()); !slices.Equal(got, []string{"VPN", "disks"}) {
		t.Errorf("the machine's: %q", got)
	}
	if got := names(set.ProofAnswers()); !slices.Equal(got, []string{"certificates"}) {
		t.Errorf("proof: %q", got)
	}
}

// TestNothingPresent: a report that no subject claims is unknown.
func TestNothingPresent(t *testing.T) {
	if got := (Set{}).ServerSummary(&netreport.Service{}).KeyEstablishment.State; got != judgement.Unknown {
		t.Errorf("server: %q", got)
	}
	if got := (Set{}).ClientSummary(&netreport.Client{}).KeyEstablishment.State; got != judgement.Unknown {
		t.Errorf("client: %q", got)
	}
}
