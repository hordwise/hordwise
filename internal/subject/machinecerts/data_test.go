package machinecerts_test

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/subject/list"
	"github.com/hordwise/hordwise/internal/subject/machinecerts"
)

// TestCertificatesThatOpenData: the key of one that opens encrypted data is a risk today, expired
// or not. One that is for nothing else has no part in the answer about certificates.
func TestCertificatesThatOpenData(t *testing.T) {
	for name, c := range map[string]struct {
		uses, data []string
		expired    bool
		risk       bool // the key is non-compliant
		signature  bool // the signature is judged
		answered   bool // it counts in the machine's answer
	}{
		"a server":                   {uses: []string{"server authentication"}, signature: true, answered: true},
		"a server, expired":          {uses: []string{"server authentication"}, expired: true},
		"documents":                  {uses: []string{"document encryption"}, data: []string{certreport.DataUseDocuments}, risk: true},
		"Always Encrypted":           {uses: []string{certreport.UseIKEIntermediate, "key recovery"}, data: []string{certreport.DataUseKeyRecovery}, risk: true},
		"Always Encrypted, client":   {uses: []string{certreport.UseIKEIntermediate, "key recovery", "client authentication"}, data: []string{certreport.DataUseKeyRecovery}, risk: true, signature: true, answered: true},
		"key recovery agent":         {uses: []string{"key recovery agent"}, data: []string{certreport.DataUseRecoveryAgent}, risk: true},
		"IPsec":                      {uses: []string{certreport.UseIKEIntermediate}, signature: true, answered: true},
		"documents, expired":         {uses: []string{"document encryption"}, data: []string{certreport.DataUseDocuments}, expired: true, risk: true},
		"documents and client":       {uses: []string{"document encryption", "client authentication"}, data: []string{certreport.DataUseDocuments}, risk: true, signature: true, answered: true},
		"documents, client, expired": {uses: []string{"document encryption", "client authentication"}, data: []string{certreport.DataUseDocuments}, expired: true, risk: true},
	} {
		report := &machinereport.Report{Certificates: []certreport.MachineCertificate{{Store: "HKLM", Owner: "machine", Subject: "CN=data", SHA256Fingerprint: "fp",
			Uses: c.uses, DataUses: c.data, Expired: c.expired, PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}, SignatureAlgorithm: "SHA256-RSA"}}}
		report.Verdicts = policy.Default(list.All()).JudgeHost(report)
		key := report.Verdicts.Of(certreport.PartMachineKey, "fp").Classification
		if (key == judgement.NonCompliant) != c.risk {
			t.Errorf("%s: the key is %q", name, key)
		}
		if got := report.Verdicts.Of(certreport.PartMachineSignature, "fp").Classification; (got != "") != c.signature {
			t.Errorf("%s: the signature is %q", name, got)
		}
		if got := len(machinecerts.Subject{}.Readiness(report)) == 1; got != c.answered {
			t.Errorf("%s: counted in the answer: %v", name, got)
		}
		if lines := strings.Join(report.Verdicts.NonCompliant.Lines(), "\n"); strings.Contains(lines, "CN=data") != c.risk && strings.Contains(lines, "data") != c.risk {
			t.Errorf("%s: findings: %s", name, lines)
		}
	}
}
