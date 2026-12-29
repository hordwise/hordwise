package machinecerts

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/certinfo"
	"github.com/dernspur/dernspur/internal/data/report/certreport"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
)

// TestAnswerWords checks the answer for keys that are refused or not known.
func TestAnswerWords(t *testing.T) {
	key := func(algorithm string) certinfo.PublicKeyReport { return certinfo.PublicKeyReport{Algorithm: algorithm} }
	entry := func(algorithm, signature string) certreport.MachineCertificate {
		return certreport.MachineCertificate{PublicKey: key(algorithm), SignatureAlgorithm: signature, ChainComplete: true}
	}
	for _, test := range []struct {
		name         string
		c            certreport.MachineCertificate
		trust        judgement.Trust
		answer, says string
	}{
		{"all known", entry("ML-DSA-65", "ML-DSA-65"), judgement.Trust{}, machinereport.ReadyYes, "post-quantum"},
		{"a key not known", entry("Tomorrow-1", "ML-DSA-65"), judgement.Trust{}, machinereport.ReadyPartly, "its key is not recognised"},
		{"neither known", entry("Tomorrow-1", "Tomorrow-1"), judgement.Trust{}, machinereport.ReadyUnknown, "its key and its signature are not recognised"},
		{"the issuer is not there", certreport.MachineCertificate{PublicKey: key("ML-DSA-65"), SignatureAlgorithm: "ML-DSA-65"}, judgement.Trust{},
			machinereport.ReadyPartly, "the issuer is not in the machine's stores"},
		{"signed by itself", certreport.MachineCertificate{PublicKey: key("ML-DSA-65"), SignatureAlgorithm: "SHA256-RSA", SelfSigned: true}, judgement.Trust{},
			machinereport.ReadyYes, "post-quantum"},
		{"a classical issuer", certreport.MachineCertificate{PublicKey: key("ML-DSA-65"), SignatureAlgorithm: "ML-DSA-65", ChainComplete: true,
			Chain: []certreport.Link{{Subject: "CN=Old CA", PublicKey: key("RSA"), Root: true}}}, judgement.Trust{}, machinereport.ReadyPartly, "its issuer's key is classical"},
		{"one not known, one classical", entry("Tomorrow-1", "SHA256-RSA"), judgement.Trust{}, machinereport.ReadyNo, "classical"},
	} {
		answer, why := postQuantumAnswer(test.trust, test.c)
		if answer != test.answer || !strings.Contains(why, test.says) {
			t.Errorf("%s: %q (%s), want %q", test.name, answer, why, test.answer)
		}
	}
}

// TestBestUse: the strongest use of a certificate's services, in any order.
func TestBestUse(t *testing.T) {
	const listening, running, notSeen = machinereport.UseListening, machinereport.UseRunning, machinereport.UseNotSeen
	for _, test := range []struct {
		uses []string
		want string
	}{{nil, ""}, {[]string{""}, ""}, {[]string{notSeen, "", running, notSeen}, running}, {[]string{running, listening}, listening}, {[]string{"", notSeen}, notSeen}} {
		services := []certreport.Service{}
		for _, use := range test.uses {
			services = append(services, certreport.Service{Service: "s", Use: use})
		}
		if got := bestUse(services); got != test.want {
			t.Errorf("%q: %q, want %q", test.uses, got, test.want)
		}
	}
	parts := certificateParts([]certreport.MachineCertificate{{UsedBy: []certreport.Service{{Service: "b", Use: running}, {Service: "a"}, {Service: "b"}}}, {}})
	if len(parts) != 2 || fmt.Sprint(parts[0].Programs) != "[a b]" || parts[0].Use != running || parts[1].Programs != nil {
		t.Errorf("parts: %+v", parts)
	}
}

// TestExpiredAreNotCounted: an expired certificate has no part in the answer,
// but its file is still among the paths.
func TestExpiredAreNotCounted(t *testing.T) {
	report := &machinereport.Report{Certificates: []certreport.MachineCertificate{{Store: "/a", Expired: true}, {Store: "/b"}}}
	if parts := (Subject{}).Readiness(report); len(parts) != 1 || parts[0].Path != "/b" {
		t.Errorf("parts: %+v", parts)
	}
	if got := fmt.Sprint(Subject{}.Paths(report)); got != "[/a /b]" {
		t.Errorf("paths: %s", got)
	}
}
