package oracle_test

// The tests of Oracle Net as a subject. They are in an outside test package
// because they use the policy, which uses the list of subjects, which holds
// Oracle Net.

import (
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/netreport"
	"github.com/dernspur/dernspur/internal/data/report/oraclereport"
	"github.com/dernspur/dernspur/internal/judge/policy"
	"github.com/dernspur/dernspur/internal/subject/list"
)

// TestJudge checks that a detected Oracle listener is classified through its
// primitive, and that nothing is classified when none is found.
func TestJudge(t *testing.T) {
	p := policy.Default(list.All())

	found := &netreport.Service{Oracle: &oraclereport.Report{ListenerDetected: true, Encryption: "NNE or none", Primitives: oraclereport.AllPrimitives()}}
	verdicts := p.JudgeServer(found).Of("oracle")
	verdict := verdicts.Of(oraclereport.PartOracleNet, oraclereport.ItemOracleNet)
	if verdict.Classification != policy.NonCompliant || !strings.Contains(verdict.Reason(), "unauthenticated Diffie-Hellman") {
		t.Errorf("classification = %q (%q)", verdict.Classification, verdict.Reason())
	}
	if len(verdicts.NonCompliant) != 1 || !strings.HasPrefix(verdicts.NonCompliant.Lines()[0], "Encryption: Oracle Net without TLS (without TLS, ") {
		t.Errorf("non-compliant = %v", verdicts.NonCompliant)
	}

	missing := &netreport.Service{Oracle: &oraclereport.Report{Primitives: []string{}}}
	none := p.JudgeServer(missing).Of("oracle")
	if none.Of(oraclereport.PartOracleNet, oraclereport.ItemOracleNet).Classification != "" || len(none.NonCompliant) != 0 {
		t.Errorf("nothing found, but classified %q with findings %v", none.Of(oraclereport.PartOracleNet, oraclereport.ItemOracleNet).Classification, none.NonCompliant)
	}
}
