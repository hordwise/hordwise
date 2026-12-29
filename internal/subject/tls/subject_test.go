package tls

import (
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/netreport"
	"github.com/dernspur/dernspur/internal/data/report/policyinfo"
	"github.com/dernspur/dernspur/internal/data/report/tlsreport"
)

// TestSummaryIsOfOneService: the HTTP/3 service that a web server advertises has
// lines of its own, and changes nothing in the web server's.
func TestSummaryIsOfOneService(t *testing.T) {
	hybrid := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}}
	hybrid.KeyEstablishment.TLS13Groups = []tlsreport.GroupReport{{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}}
	report := &netreport.Service{TLS: hybrid,
		QUICScan: &netreport.Service{TLS: &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3"}}}}}
	if got := (Subject{}).Summary(report); got.KeyEstablishment.State != judgement.PQOnly || got.Status.State != judgement.Ready {
		t.Errorf("the web server: %+v", got)
	}
	if got := (Subject{}).Summary(report.QUICScan); got.KeyEstablishment.State != judgement.Unknown {
		t.Errorf("its HTTP/3 service: %+v", got)
	}
}

// TestClientSummary has a client of each kind: it gets post-quantum key
// exchange if it puts it first, whatever else it can fall back to.
func TestClientSummary(t *testing.T) {
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}
	classical := tlsreport.GroupReport{Name: "x25519", Primitives: []string{"X25519"}}
	for _, c := range []struct {
		name     string
		versions []string
		groups   []tlsreport.GroupReport
		cipher   string
		want     string
		answer   string
	}{
		{"post-quantum only", []string{"TLS 1.3"}, []tlsreport.GroupReport{hybrid}, "AES-256", judgement.PQOnly, machinereport.ReadyYes},
		{"TLS 1.2 as well", []string{"TLS 1.2", "TLS 1.3"}, []tlsreport.GroupReport{hybrid}, "AES-256", judgement.PQWithFallback, machinereport.ReadyYes},
		{"post-quantum first", []string{"TLS 1.3"}, []tlsreport.GroupReport{hybrid, classical}, "AES-256", judgement.PQWithFallback, machinereport.ReadyYes},
		{"classical first", []string{"TLS 1.3"}, []tlsreport.GroupReport{classical, hybrid}, "AES-256", judgement.ClassicalPreferred, machinereport.ReadyYes},
		{"a cipher with no encryption", []string{"TLS 1.3"}, []tlsreport.GroupReport{hybrid}, "NULL-cipher", judgement.EncryptionOptional, machinereport.ReadyYes},
		{"classical only", []string{"TLS 1.3"}, []tlsreport.GroupReport{classical}, "AES-256", judgement.NoPQ, machinereport.ReadyNo},
		{"TLS 1.2 with no groups", []string{"TLS 1.2"}, nil, "AES-256", judgement.NoPQ, machinereport.ReadyNo},
		{"nothing read", nil, nil, "AES-256", judgement.Unknown, machinereport.ReadyUnknown},
	} {
		client := &tlsreport.ClientReport{Groups: c.groups, CipherSuites: []tlsreport.CipherSuiteReport{{Primitives: []string{c.cipher}}}}
		for _, version := range c.versions {
			client.ProtocolVersions = append(client.ProtocolVersions, tlsreport.VersionReport{Version: version, Supported: true})
		}
		report := &netreport.Client{TLS: client}
		if got := (ClientSubject{}).Summary(report).KeyEstablishment; got.State != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if got := (ClientSubject{}).Readiness(report); got.Answer != c.answer {
			t.Errorf("%s: answer %q (%s), want %q", c.name, got.Answer, got.Why, c.answer)
		}
	}
}

// TestClientWithoutTLS13: an ML-KEM group is of no use to a client that does
// not offer TLS 1.3, so it is not ready. If its versions were not read, the group counts.
func TestClientWithoutTLS13(t *testing.T) {
	groups := []tlsreport.GroupReport{{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}, {Name: "x25519", Primitives: []string{"X25519"}}}
	for _, c := range []struct {
		versions     []string
		word, answer string
	}{
		{[]string{"TLS 1.2", "TLS 1.3"}, judgement.PQWithFallback, machinereport.ReadyYes},
		{[]string{"DTLS 1.3"}, judgement.PQWithFallback, machinereport.ReadyYes},
		{[]string{"TLS 1.2"}, judgement.NoPQ, machinereport.ReadyNo},
		{nil, judgement.PQWithFallback, machinereport.ReadyYes},
	} {
		client := &tlsreport.ClientReport{Groups: groups}
		for _, version := range c.versions {
			client.ProtocolVersions = append(client.ProtocolVersions, tlsreport.VersionReport{Version: version, Supported: true, Primitives: []string{strings.Replace(version, " ", "-", 1)}})
		}
		report := &netreport.Client{TLS: client}
		if got := (ClientSubject{}).Summary(report).KeyEstablishment; got.State != c.word || (c.word == judgement.NoPQ && !strings.Contains(got.Reason, "does not offer TLS 1.3")) {
			t.Errorf("%v: summary %q", c.versions, got)
		}
		if got := (ClientSubject{}).Readiness(report); got.Answer != c.answer {
			t.Errorf("%v: answer %+v", c.versions, got)
		}
	}
}

// TestClientTrust: a policy that does not trust ML-KEM is obeyed, and is the
// reason given.
func TestClientTrust(t *testing.T) {
	report := &netreport.Client{Trust: judgement.NewTrust([]policyinfo.Untrusted{{Name: "ML-KEM", Reason: "weak"}}), TLS: &tlsreport.ClientReport{ServerNameRequested: "www.example",
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
		Groups:           []tlsreport.GroupReport{{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}}}}
	got := ClientSubject{}.Readiness(report)
	if got.Answer != machinereport.ReadyNo || !strings.Contains(got.Why, "trust") || !strings.HasSuffix(got.Why, " (asked for www.example)") {
		t.Errorf("%+v", got)
	}
}

func TestSignatureNote(t *testing.T) {
	pq, classical := tlsreport.SchemeReport{Name: "mldsa65", Primitives: []string{"ML-DSA-65"}}, tlsreport.SchemeReport{Name: "ed25519", Primitives: []string{"Ed25519"}}
	for want, schemes := range map[string][]tlsreport.SchemeReport{"both post-quantum and classical": {pq, classical}, "only post-quantum": {pq}, "only classical": {classical}} {
		if got := signatureNote(schemes); !strings.HasPrefix(got, "The client accepts "+want+" certificates") {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
