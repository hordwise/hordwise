package estate_test

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/results"
	"github.com/dernspur/dernspur/internal/judge/estate"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/subject/stackanswers"
)

// madeUp is a host subject with an answer of its own. Only ReadinessAnswer is
// used here, so the rest of subject.Host is left to the embedded nil.
type madeUp struct {
	subject.Host
	answer subject.MachineAnswer
}

func (m madeUp) ReadinessAnswer() subject.MachineAnswer { return m.answer }

// TestAnswerOfAMadeUpSubject: a new check with an answer of its own reaches
// the readiness report without a change to this package, and counts in the
// machine's answer only if it is about recorded traffic.
func TestAnswerOfAMadeUpSubject(t *testing.T) {
	for _, harvestNow := range []bool{true, false} {
		own := subject.MachineAnswer{Protocol: "Tinc", Label: "Tinc", HarvestNow: harvestNow}
		readiness := &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, machinereport.ReadyYes, machinereport.AnswerSSH, machinereport.ReadyNone),
			Parts: []machinereport.PQPart{{Protocol: "Tinc", What: "tinc network", PostQuantum: machinereport.ReadyNo, Why: "made up"}}}
		readiness.Answers.Set(own.With(machinereport.ReadyNo))
		record := results.Record{Machine: &machinereport.Report{PQReadiness: readiness}}

		report := estate.Build(subject.Set{Hosts: []subject.Host{stackanswers.NewTLS(), stackanswers.NewSSH(), madeUp{answer: own}}}, nil, nil, []results.Record{record}, nil, "test")
		machine := report.Machines[0]

		want := estate.Yes
		if harvestNow {
			want = estate.Partly // TLS ready, this one not
		}
		if machine.Answer != want || machine.AnswerFor("Tinc") != machinereport.ReadyNo {
			t.Errorf("harvestNow %v: answer %q, its own %q", harvestNow, machine.Answer, machine.AnswerFor("Tinc"))
		}
		// TLS and SSH are shown on their own, so only the made-up one is here.
		if len(report.Answers) != 1 || report.Answers[0].Label != "Tinc" {
			t.Errorf("the report lacks the answer's label: %+v", report.Answers)
		}
	}
}
