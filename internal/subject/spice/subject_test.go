package spice

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/spicereport"
)

// TestAnswers: the summary's word and the readiness answer agree, and a server that sends the scan to
// its TLS port is not called unready.
func TestAnswers(t *testing.T) {
	plain, tls := spicereport.Channel{Name: "Main", Unencrypted: true}, spicereport.Channel{Name: "Main"}
	for name, c := range map[string]struct {
		report       spicereport.Report
		word, answer string
	}{
		"no answer":    {spicereport.Report{}, judgement.Unknown, machinereport.ReadyUnknown},
		"no channel":   {spicereport.Report{ServerDetected: true}, judgement.Unknown, machinereport.ReadyUnknown},
		"TLS only":     {spicereport.Report{ServerDetected: true, Channels: []spicereport.Channel{tls}}, judgement.Unknown, machinereport.ReadyUnknown},
		"TLS for some": {spicereport.Report{ServerDetected: true, Channels: []spicereport.Channel{tls, plain}}, judgement.NoPQ, machinereport.ReadyNo},
	} {
		report := &netreport.Service{SPICE: &c.report}
		if got := (Subject{}).Summary(report).KeyEstablishment.State; got != c.word {
			t.Errorf("%s: %q, want %q", name, got, c.word)
		}
		if got := (Subject{}).Readiness(report).Answer; got != c.answer {
			t.Errorf("%s: answer %q, want %q", name, got, c.answer)
		}
	}
}
