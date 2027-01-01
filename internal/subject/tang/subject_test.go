package tang_test

// In an outside test package because the policy uses the list of subjects, which holds this one.

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/tangreport"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/judge/readiness"
	"github.com/hordwise/hordwise/internal/subject/list"
)

func server() *tangreport.Server {
	return &tangreport.Server{Folder: "/k", Keys: []tangreport.Key{
		{File: "/k/a.jwk", Purpose: tangreport.PurposeExchange, Algorithm: "ECDH", Curve: "P-521", Bits: 521},
		{File: "/k/b.jwk", Purpose: tangreport.PurposeSigning, Algorithm: "ECDSA", Curve: "P-521", Bits: 521},
		{File: "/k/c.jwk", Purpose: tangreport.PurposeExchange, Algorithm: "ML-KEM-768"},
		{File: "/k/.d.jwk", Purpose: tangreport.PurposeExchange, Algorithm: "ECDH", Curve: "P-521", Bits: 521, Replaced: true},
		{File: "/k/e.jwk", NotRead: "not a JSON Web Key"},
	}}
}

// TestJudge: an exchange key is a risk today, a signing key is accepted for now, ML-KEM is
// what is wanted, and a replaced key is judged as the others are.
func TestJudge(t *testing.T) {
	verdicts := policy.Default(list.All()).JudgeHost(&machinereport.Report{TangServer: server()})
	for file, want := range map[string]string{
		"/k/a.jwk": judgement.NonCompliant, "/k/b.jwk": "compliant-not-preferred", "/k/c.jwk": "compliant",
		"/k/.d.jwk": judgement.NonCompliant, "/k/e.jwk": "",
	} {
		if got := verdicts.Of(tangreport.PartKey, file).Classification; got != want {
			t.Errorf("%s: got %q, want %q", file, got, want)
		}
	}
	if lines := strings.Join(verdicts.NonCompliant.Lines(), "\n"); !strings.Contains(lines, "Tang server key: ECDH P-521 (/k/a.jwk)") {
		t.Errorf("no finding: %s", lines)
	}
}

// TestNoReadinessPart: the keys unlock the disks of other machines, and do not change what is
// said of this one's.
func TestNoReadinessPart(t *testing.T) {
	report := &machinereport.Report{TangServer: server()}
	if answer := readiness.Assess(list.All(), report).Answer(machinereport.AnswerDisk); answer != "" {
		t.Errorf("data at rest: %q", answer)
	}
}
