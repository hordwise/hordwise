package rustdesk

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
)

// The summary and the readiness answer say the same.
func TestAnswers(t *testing.T) {
	t.Parallel()
	for kind, want := range map[string][2]string{
		rustdeskreport.KindComputer: {judgement.NoPQ, machinereport.ReadyNo},
		rustdeskreport.KindServer:   {judgement.NotApplicable, machinereport.ReadyNotApplicable},
		"":                          {judgement.Unknown, machinereport.ReadyUnknown},
	} {
		report := &netreport.Service{RustDesk: &rustdeskreport.Report{Kind: kind}}
		if got := (Server{}).Summary(report).KeyEstablishment; got.State != want[0] {
			t.Errorf("%q: the summary says %q", kind, got.State)
		}
		if got := (Server{}).Readiness(report); got.Answer != want[1] || got.Why == "" {
			t.Errorf("%q: readiness is %+v", kind, got)
		}
	}
}
