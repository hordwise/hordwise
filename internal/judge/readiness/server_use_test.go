package readiness

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/opensshreport"
	"github.com/dernspur/dernspur/internal/data/report/settingreport"
	"github.com/dernspur/dernspur/internal/subject/list"
)

// TestIdleServerCounts: whether an SSH server runs, or is set to start, is said but
// does not change the answers (the server here is classical, and the client is not).
func TestIdleServerCounts(t *testing.T) {
	const program = "/usr/sbin/sshd"
	for name, test := range map[string]struct {
		starts   string
		ports    []int // of the program that uses it, nil if there is none
		complete bool
		use      string
	}{
		"listening":           {opensshreport.StartsYes, []int{22}, true, machinereport.UseListening},
		"running":             {opensshreport.StartsNo, []int{}, true, machinereport.UseRunning},
		"set to start":        {opensshreport.StartsYes, nil, true, machinereport.UseSetToStart},
		"switched off":        {opensshreport.StartsNo, nil, true, machinereport.UseSwitchedOff},
		"switched off, maybe": {opensshreport.StartsNo, nil, false, machinereport.UseSwitchedOff},
		"not known":           {"", nil, true, ""},
	} {
		report := &machinereport.Report{Running: &machinereport.RunningPrograms{Complete: test.complete}, ReadinessFacts: &machinereport.ReadinessFacts{},
			SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config", Program: program, Version: "8.0", Starts: test.starts,
				HostKeys: []opensshreport.HostKey{{Kind: "Ed25519", Algorithm: settingreport.Algorithm{Name: "ssh-ed25519", Primitives: []string{"Ed25519"}}}}}},
			SSHClients: []opensshreport.Client{{Path: "/etc/ssh/ssh_config", Program: "/usr/bin/ssh", Version: "10.0"}}}
		if test.ports != nil {
			report.ReadinessFacts.Files = []machinereport.FileUse{{Path: program, Programs: []string{"sshd"}, Ports: test.ports}}
		}
		r := Assess(list.All(), report)
		if got := r.Answers.Of(machinereport.AnswerSSH); got != machinereport.ReadyPartly {
			t.Errorf("%s: SSH %q", name, got)
		}
		if got := r.Answers.Of(machinereport.AnswerSSHKeys); got != machinereport.ReadyNo {
			t.Errorf("%s: SSH keys %q", name, got)
		}
		found := 0
		for _, part := range r.Parts {
			if part.Path == "/etc/ssh/sshd_config" { // its key exchange, host keys and login keys
				found++
				if part.Use != test.use {
					t.Errorf("%s: %s is %q, want %q", name, part.What, part.Use, test.use)
				}
			}
		}
		if found != 3 {
			t.Errorf("%s: %d parts", name, found)
		}
	}
}
