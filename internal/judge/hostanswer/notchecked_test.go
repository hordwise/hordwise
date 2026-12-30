package hostanswer

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/subject/list"
)

// TestNotChecked: a topic that the scan cannot look into (VPNs on Windows) is not said to
// be missing from the machine.
func TestNotChecked(t *testing.T) {
	for _, c := range []struct {
		tls        string
		notChecked []string
		want       string
	}{
		{machinereport.ReadyYes, []string{machinereport.AnswerVPN}, "TLS ready, no SSH found, VPN not checked"},
		{machinereport.ReadyYes, nil, "TLS ready, no SSH found, no VPN found"},
		{machinereport.ReadyNone, []string{machinereport.AnswerVPN}, "no TLS or SSH software"},
		{machinereport.ReadyNone, nil, "no TLS, SSH or VPN software"},
	} {
		readiness := &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, c.tls), NotChecked: c.notChecked}
		if got := Summarise(list.All(), judgement.Trust{}, readiness).KeyEstablishment.Reason; got != c.want {
			t.Errorf("TLS %s, not checked %v: %q, want %q", c.tls, c.notChecked, got, c.want)
		}
	}
}
