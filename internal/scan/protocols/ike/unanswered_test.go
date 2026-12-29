package ike

import (
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dernspur/dernspur/internal/data/report/coverage"
	"github.com/dernspur/dernspur/internal/data/report/ikereport"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/netreport"
	ikesubject "github.com/dernspur/dernspur/internal/subject/ike"
)

// TestPostQuantumOffersLost: a server that never answers an offer with an
// additional key exchange is not said to lack ML-KEM, and does not hold up
// the scan for a timeout at each algorithm it refuses.
func TestPostQuantumOffersLost(t *testing.T) {
	t.Parallel()
	const timeout = 200 * time.Millisecond
	policy := serverPolicy{
		encryption: []transform{{transformEncryption, 20, 256}}, prf: []uint16{5}, groups: []uint16{19}, loseAdditional: true,
	}
	started := time.Now()
	report := (&Scanner{Address: startServer(t, policy), Timeout: timeout}).Scan()
	if took := time.Since(started); took > 20*timeout {
		t.Errorf("took %v", took)
	}
	checkNames(t, "key establishment", report.KeyEstablishment, []string{"ECP-256 (NIST P-256)"})
	checkNames(t, "encryption", report.Encryption, []string{"AES-GCM-16 (256-bit key)"})
	if !report.PostQuantumUnanswered() || !slices.Contains(report.Incomplete, coverage.NoAnswer) {
		t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
	}
	for _, name := range []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"} {
		if !strings.Contains(strings.Join(report.Problems, "\n"), name) {
			t.Errorf("%s not named in %q", name, report.Problems)
		}
	}
	server := &netreport.Service{IKE: report}
	if got := (ikesubject.Subject{}).Readiness(server); got.Answer != machinereport.ReadyUnknown {
		t.Errorf("readiness %+v", got)
	}
	if got := (ikesubject.Subject{}).Summary(server).KeyEstablishment; got.State != judgement.Unknown {
		t.Errorf("summary %+v", got)
	}

	// The same server answering is a plain "no".
	policy.loseAdditional = false
	report = (&Scanner{Address: startServer(t, policy), Timeout: timeout}).Scan()
	server.IKE = report
	if got := (ikesubject.Subject{}).Readiness(server); got.Answer != machinereport.ReadyNo || report.PostQuantumUnanswered() {
		t.Errorf("answering: %+v, problems %q", got, report.Problems)
	}
}

// TestUnansweredButAccepted: one ML-KEM exchange accepted is a "yes",
// whatever became of the others.
func TestUnansweredButAccepted(t *testing.T) {
	t.Parallel()
	mlkem := ikereport.Describe(ikereport.PostQuantumKeyEstablishmentMethods[0])
	server := &netreport.Service{IKE: &ikereport.Report{IKEv2Supported: true, PostQuantumKeyEstablishment: []ikereport.AlgorithmReport{mlkem},
		Problems: []string{ikereport.UnansweredPostQuantum + " (another)"}}}
	if got := (ikesubject.Subject{}).Readiness(server); got.Answer != machinereport.ReadyYes {
		t.Errorf("readiness %+v", got)
	}
}

// TestCutOff: a server that accepts ML-KEM and stops answering, wherever in the scan,
// is never said to lack it (it was, when it stopped among the first groups), and
// the scan does not wait for a timeout at every offer left.
func TestCutOff(t *testing.T) {
	t.Parallel()
	const timeout = 150 * time.Millisecond
	mlkem := ikereport.PostQuantumKeyEstablishmentMethods[0].ID
	for _, answers := range []int64{1, 2, 5, 12, 25} {
		t.Run(strconv.FormatInt(answers, 10), func(t *testing.T) {
			t.Parallel()
			var given atomic.Int64
			policy := plainPolicy()
			policy.additional = []uint16{mlkem}
			policy.alter = func(_, reply []byte) []byte {
				if given.Add(1) > answers {
					return nil
				}
				return reply
			}
			started := time.Now()
			report := (&Scanner{Address: startServer(t, policy), Timeout: timeout}).Scan()
			if took := time.Since(started); took > 10*timeout {
				t.Errorf("took %v", took)
			}
			problems := strings.Join(report.Problems, "\n")
			if strings.Count(problems, "the scan stopped early") != 1 || !slices.Contains(report.Incomplete, coverage.Blocked) {
				t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
			}
			if !strings.HasPrefix(report.IKEv1, "not checked") || report.IKEv1Detected {
				t.Errorf("IKEv1 %q", report.IKEv1)
			}
			server := &netreport.Service{IKE: report}
			if got := (ikesubject.Subject{}).Readiness(server); got.Answer == machinereport.ReadyNo {
				t.Errorf("readiness %+v", got)
			}
			if got := (ikesubject.Subject{}).Summary(server).KeyEstablishment; got.State == judgement.NoPQ {
				t.Errorf("summary %+v", got)
			}
		})
	}
}
