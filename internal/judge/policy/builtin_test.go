package policy

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// TestTwoBuiltInPolicies: there are two built-in policies because there are
// two questions to answer: what is good today, and what comes next. If you are
// here because you added a third, read the top of builtin.go first: whatever
// it is for belongs in one of the two, or in a user's own policy file.
func TestTwoBuiltInPolicies(t *testing.T) {
	if len(BuiltInNames) != 2 {
		t.Errorf("there are %d built-in policies, and there should only ever be two: %q", len(BuiltInNames), BuiltInNames)
	}
}

// soundKeys are classical keys and signatures of a size that is sound today.
var soundKeys = [][]string{
	{"RSA", "RSA-2048"}, {"RSA", "RSA-4096"}, {"RSA", "RSA-PSS", "SHA-256"}, {"ECDSA", "P-256"},
	{"ECDSA", "P-384", "SHA-384"}, {"ECDSA", "brainpoolP256r1"}, {"Ed25519"}, {"Ed448"},
}

// certificateUses are the places a certificate can have in a chain. SSH host
// keys are the first of them.
var certificateUses = []string{UseEndEntity, UseCertificateAuthority, UseCertificateAuthorityIntermediate, UseCertificateAuthorityRoot}

// TestClassicalCertificates is one of the two differences between the policies: a sound
// classical certificate is compliant, though not preferred, in the standard
// one, and non-compliant in the strict one. Weak ones, and the keys that sign
// software, fail in both, and nothing else differs but TLS 1.2 (TestTLS12Fallback).
func TestClassicalCertificates(t *testing.T) {
	standard, strict := BuiltIn(Standard, list.All()), BuiltIn(Strict, list.All())
	for _, use := range certificateUses {
		for _, primitives := range soundKeys {
			got := standard.ClassifyAs(ProtocolTLS, use, "x", primitives)
			if got.Classification != NotPreferred || !strings.Contains(got.Reason(), judgement.ClassicalCertificateReason) {
				t.Errorf("standard, %s, %v: %+v", use, primitives, got)
			}
			if got := strict.ClassifyAs(ProtocolTLS, use, "x", primitives); got.Classification != NonCompliant {
				t.Errorf("strict, %s, %v: %+v", use, primitives, got)
			}
		}
		for _, primitives := range [][]string{{"RSA", "RSA-1024"}, {"RSA", "RSA-2048", "SHA-1"}, {"DSA"}, {"ECDSA", "P-192"}} {
			for _, p := range []*Policy{standard, strict} {
				if got := p.ClassifyAs(ProtocolTLS, use, "x", primitives); got.Classification != NonCompliant {
					t.Errorf("%s, %s, %v: %+v", p.Name, use, primitives, got)
				}
			}
		}
	}
	for _, use := range []string{"", UseKeyEstablishment, UseClassicalFallback, UseHybridClassical, UseSoftwareSigning, UseStrongMAC, UseWeakMAC} {
		for _, name := range standard.PrimitiveNames() {
			a, b := standard.ClassifyAs(ProtocolTLS, use, "x", []string{name}), strict.ClassifyAs(ProtocolTLS, use, "x", []string{name})
			if a.Classification != b.Classification {
				t.Errorf("%s as %q: standard says %s and strict says %s", name, use, a.Classification, b.Classification)
			}
		}
	}
	if !standard.Trust().AllowsClassicalAuthentication() || strict.Trust().AllowsClassicalAuthentication() {
		t.Error("the readiness answers should allow classical certificates under the standard policy only")
	}
}

// TestTLS12Fallback is the other difference: TLS 1.2 beside post-quantum TLS 1.3, with
// its curves and cipher suites, is compliant, though not preferred, in the standard policy
// and non-compliant in the strict one, for the reasons it has when it is no fallback.
// Classical groups of TLS 1.3 stay a fallback in both.
func TestTLS12Fallback(t *testing.T) {
	standard, strict := BuiltIn(Standard, list.All()), BuiltIn(Strict, list.All())
	rules := standard.Uses[UseTLS12Fallback]
	if len(rules) == 0 || len(rules) != len(strict.Uses[UseTLS12Fallback]) {
		t.Errorf("%d rules in standard, %d in strict", len(rules), len(strict.Uses[UseTLS12Fallback]))
	}
	for name := range rules {
		if got := standard.ClassifyAs(ProtocolTLS, UseTLS12Fallback, "x", []string{name}); got.Classification != NotPreferred || !judgement.IsFallback(got.Reasons[0].Text) {
			t.Errorf("standard, %s: %+v", name, got)
		}
		got, general := strict.ClassifyAs(ProtocolTLS, UseTLS12Fallback, "x", []string{name}), strict.Classify(ProtocolTLS, "x", []string{name})
		if got.Classification != NonCompliant || got.Reason() != general.Reason() {
			t.Errorf("strict, %s: %+v, want the general rule's %+v", name, got, general)
		}
	}
	// A server that follows the client's order: TLS 1.2 is a fallback, and so is x25519.
	curve := classicalGroup
	report := fallbackReport(tlsreport.PreferenceClient, hybridGroup, classicalGroup)
	report.KeyEstablishment.TLS12ECDHECurves = []tlsreport.GroupReport{curve}
	for pol, want := range map[*Policy]string{standard: NotPreferred, strict: NonCompliant} {
		v := judgeTLS(pol, report)
		for part, item := range map[string]string{tlsreport.PartVersion: "TLS 1.2", tlsreport.PartECDHECurve: curve.Name, tlsreport.PartCipherSuite: tlsreport.CipherSuiteItem("TLS 1.2", "good")} {
			if got := v.Of(part, item).Classification; got != want {
				t.Errorf("%s: %s is %s, want %s", pol.Name, item, got, want)
			}
		}
		if got := v.Of(tlsreport.PartTLS13Group, classicalGroup.Name); got.Classification != NotPreferred || got.Reasons[0].Text != FallbackReason {
			t.Errorf("%s: x25519 in TLS 1.3 is %+v", pol.Name, got)
		}
	}
}

// TestRarelyUsedIsNoFault: only a weakness counts against an algorithm, and not that few
// products use it or that NIST has not approved it. A 128-bit key is a weakness in
// any cipher, and in what keys are derived with, but not in an integrity algorithm.
func TestRarelyUsedIsNoFault(t *testing.T) {
	for _, name := range []string{Standard, Strict} {
		pol := BuiltIn(name, list.All())
		for _, sound := range []string{"AES-192", "AES-XCBC", "AES-CMAC", "UMAC-128", "CCM", "Serpent", "Twofish", "ARIA-256", "Camellia-192", "Camellia-256"} {
			if got := pol.Classify("ike", sound, []string{sound}); got.Classification != Compliant {
				t.Errorf("%s: %s is %+v", name, sound, got)
			}
		}
		for _, short := range []string{"AES-128", "ARIA-128", "Camellia-128"} {
			if got := pol.Classify("ike", short, []string{short}); got.Classification != NotPreferred || got.Reasons[0].Text != "weaker against quantum computers" {
				t.Errorf("%s: %s is %+v", name, short, got)
			}
		}
		for want, algorithms := range map[string][]ikereport.Algorithm{NotPreferred: ikereport.PRFAlgorithms, Compliant: ikereport.IntegrityAlgorithms} {
			for _, algorithm := range algorithms {
				if strings.HasPrefix(algorithm.Name, "AES") {
					if got := pol.Classify("ike", algorithm.Name, algorithm.Primitives); got.Classification != want {
						t.Errorf("%s: %s is %+v, want %s", name, algorithm.Name, got, want)
					}
				}
			}
		}
	}
}

// TestDTLS12Fallback: what is said of DTLS 1.2 names DTLS 1.2, in a service's report and
// in a client's.
func TestDTLS12Fallback(t *testing.T) {
	pol := BuiltIn(Standard, list.All())
	report := fallbackReport(tlsreport.PreferenceClient, hybridGroup, classicalGroup)
	report.ProtocolVersions = []tlsreport.VersionReport{{Version: "DTLS 1.2", Supported: true, Primitives: []string{"DTLS-1.2"}}}
	report.CipherSuites[0].Version = "DTLS 1.2"
	const want = "DTLS 1.2 fallback"
	v := judgeTLS(pol, report)
	for part, item := range map[string]string{tlsreport.PartVersion: "DTLS 1.2", tlsreport.PartCipherSuite: tlsreport.CipherSuiteItem("DTLS 1.2", "good")} {
		if got := v.Of(part, item); got.Reasons[0].Text != want {
			t.Errorf("%s: %+v", item, got)
		}
	}
	for _, family := range []string{"TLS", "DTLS"} {
		client := &netreport.Client{TLS: &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybridGroup, classicalGroup},
			CipherSuites:     []tlsreport.CipherSuiteReport{{Name: "good", Primitives: []string{"ECDHE", "RSA", "AES-256", "GCM", "SHA-384"}}},
			ProtocolVersions: []tlsreport.VersionReport{{Version: family + " 1.3", Primitives: []string{family + "-1.3"}}, {Version: family + " 1.2", Primitives: []string{family + "-1.2"}}}}}
		v := judgeClient(pol, client, "tls")
		for part, item := range map[string]string{tlsreport.PartVersion: family + " 1.2", tlsreport.PartCipherSuite: "good"} {
			if got := v.Of(part, item).Reasons[0].Text; got != family+" 1.2 fallback" {
				t.Errorf("a client's %s: %q", item, got)
			}
		}
		if got := v.Of(tlsreport.PartGroup, "x25519").Reasons[0].Text; got != "classical fallback" {
			t.Errorf("a client's group: %q", got)
		}
	}
}

// TestExtends: a file can build on either policy, has its certificate setting
// unless it gives its own, and is told what to write if it gets this wrong.
func TestExtends(t *testing.T) {
	for _, c := range []struct {
		text    string
		allowed bool
		says    string // the error
	}{
		{`"extends": "standard"`, true, ""},
		{`"extends": "strict"`, false, ""},
		{`"extends": "strict", "readiness": {"classical_authentication": "allowed"}`, true, ""},
		{`"extends": "standard", "readiness": {"classical_authentication": "refused"}`, false, ""},
		{`"primitives": {}`, false, ""},
		{`"extends": "cnsa"`, false, `"extends" is "cnsa", but it can only be standard or strict`},
		{`"extends_default": true`, false, `has no field called "extends_default"`},
		{`"readiness": {"classical_authentication": "maybe"}`, false, `"classical_authentication", under "readiness", is "maybe". Use allowed or refused`},
	} {
		p, err := loadText(t, `{"name": "t", `+c.text+`}`)
		if c.says != "" {
			if err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s: got error %v", c.text, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Trust().AllowsClassicalAuthentication(); got != c.allowed {
			t.Errorf("%s: classical certificates allowed is %v", c.text, got)
		}
	}
}

// TestGeneralRuleReachesCertificates: a rule in a file for a primitive
// everywhere is not undone by the standard policy's rule for certificates.
func TestGeneralRuleReachesCertificates(t *testing.T) {
	p, err := loadText(t, `{"name": "t", "extends": "standard", "primitives": {"RSA-2048": {"classification": "non-compliant", "reason": "ours"}}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, use := range certificateUses {
		if got := p.ClassifyAs(ProtocolTLS, use, "x", []string{"RSA", "RSA-2048"}); got.Classification != NonCompliant {
			t.Errorf("%s: %+v", use, got)
		}
	}
}
