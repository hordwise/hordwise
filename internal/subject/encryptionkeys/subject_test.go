package encryptionkeys_test

// In an outside test package because the policy uses the list of subjects, which holds this one.

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/judge/readiness"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// TestJudge: a classical key is a risk today, whether or not it is known to encrypt, and ML-KEM
// is what is wanted, with any classical key beside it.
func TestJudge(t *testing.T) {
	report := &machinereport.Report{EncryptionKeys: []encryptionkeyreport.Key{
		{File: "/a", Use: encryptionkeyreport.UseEncryption, Algorithm: "X25519"},
		{File: "/b", Use: encryptionkeyreport.UseNotKnown, Algorithm: "RSA", Bits: 4096},
		{File: "/c", Use: encryptionkeyreport.UseEncryption, Algorithm: "Elgamal", Bits: 2048},
		{File: "/d", Use: encryptionkeyreport.UseEncryption, Algorithm: "ECDH", Curve: "brainpoolP256r1"},
		{File: "/e", Use: encryptionkeyreport.UseEncryption, Algorithm: "ML-KEM-768+brainpoolP384r1"},
		{File: "/f", Line: 2, Use: encryptionkeyreport.UseEncryption, Algorithm: "ML-KEM-768+X25519"},
		{File: "/f", Line: 3, Use: encryptionkeyreport.UseEncryption, Algorithm: "X25519"},
		{File: "/g", Use: encryptionkeyreport.UseEncryption, Algorithm: "ML-KEM-1024"},
		{File: "/h", NotRead: "a reason"},
		{File: "/i", Use: encryptionkeyreport.UseBackupMaster, PublicOnly: true, Algorithm: "RSA", Bits: 4096},
		{File: "/k", Use: encryptionkeyreport.UseDiskRecovery, PublicOnly: true, Algorithm: "RSA", Bits: 2048},
		{File: "/j", Use: encryptionkeyreport.UseCrashDumps, PublicOnly: true, Algorithm: "RSA", Bits: 4096},
	}}
	for _, p := range []*policy.Policy{policy.BuiltIn(policy.Standard, list.All()), policy.BuiltIn(policy.Strict, list.All())} {
		verdicts := p.JudgeHost(report)
		for item, want := range map[string]string{
			"/a": judgement.NonCompliant, "/b": judgement.NonCompliant, "/c": judgement.NonCompliant, "/d": judgement.NonCompliant,
			"/e": "compliant", "/f:2": "compliant", "/f:3": judgement.NonCompliant, "/g": "compliant", "/h": "", "/i": judgement.NonCompliant, "/j": judgement.NonCompliant, "/k": judgement.NonCompliant,
		} {
			if got := verdicts.Of(encryptionkeyreport.PartKey, item); got.Classification != want {
				t.Errorf("%s: %s: got %q (%s), want %q", p.Name, item, got.Classification, got.Reason(), want)
			}
		}
		if lines := strings.Join(verdicts.NonCompliant.Lines(), "\n"); !strings.Contains(lines, "Encryption key: X25519 (/f:3)") {
			t.Errorf("no finding: %s", lines)
		}
	}
}

// TestNoReadinessPart: the keys do not change what is said of the machine's disks.
func TestNoReadinessPart(t *testing.T) {
	report := &machinereport.Report{EncryptionKeys: []encryptionkeyreport.Key{{File: "/a", Algorithm: "X25519"}}}
	if answer := readiness.Assess(list.All(), report).Answer(machinereport.AnswerDisk); answer != "" {
		t.Errorf("data at rest: %q", answer)
	}
}
