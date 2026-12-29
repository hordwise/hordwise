package openssh

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/opensshreport"
)

func TestRunningText(t *testing.T) {
	for want, test := range map[string]struct {
		part     machinereport.PQPart
		complete bool
	}{
		"yes, listening on 22": {machinereport.PQPart{Use: machinereport.UseListening, Programs: []string{"sshd"}, Ports: []int{22}}, true},
		"yes":                  {machinereport.PQPart{Use: machinereport.UseRunning, Programs: []string{"sshd"}}, true},
		"when somebody connects, as systemd listens on 22 and starts it": {machinereport.PQPart{Use: machinereport.UseListening, Programs: []string{"systemd"}, Ports: []int{22}}, true},
		"no": {machinereport.PQPart{Use: machinereport.UseSwitchedOff}, true},
		"not seen (not every program could be looked at)": {machinereport.PQPart{Use: machinereport.UseSetToStart}, false},
		"": {machinereport.PQPart{}, true},
	} {
		test.part.Protocol, test.part.Path = machinereport.AnswerSSH, etcConfig
		report := &machinereport.Report{Running: &machinereport.RunningPrograms{Complete: test.complete}}
		readiness := &machinereport.PQReadiness{Parts: []machinereport.PQPart{{Protocol: machinereport.AnswerSSHKeys, Path: etcConfig}, test.part}}
		if got := runningText(report, readiness, opensshreport.Server{Path: etcConfig}); got != want {
			t.Errorf("%q, want %q", got, want)
		}
		if got := runningText(report, readiness, opensshreport.Server{Path: portConfig}); got != "" {
			t.Errorf("another server: %q", got)
		}
	}
	if got := runningText(&machinereport.Report{}, nil, opensshreport.Server{}); got != "" {
		t.Errorf("no answers: %q", got)
	}
}
