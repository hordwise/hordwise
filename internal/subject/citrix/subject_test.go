package citrix

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/citrixreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
)

// The summary and the readiness answer say the same: that nobody can tell.
func TestAnswers(t *testing.T) {
	t.Parallel()
	for detected, want := range map[bool]string{true: notVisible, false: notDetected} {
		report := &netreport.Service{Citrix: &citrixreport.Report{ServerDetected: detected}}
		if got := (Server{}).Summary(report).KeyEstablishment; got.State != judgement.Unknown || got.Reason != want {
			t.Errorf("%v: the summary says %+v", detected, got)
		}
		if got := (Server{}).Readiness(report); got.Answer != machinereport.ReadyUnknown || got.Why != want {
			t.Errorf("%v: readiness is %+v", detected, got)
		}
	}
}
