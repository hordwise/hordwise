package ike

import (
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/ikereport"
	"github.com/dernspur/dernspur/internal/data/report/netreport"
)

// TestSummary checks the summary lines of an IKE report, and that the verdict
// on the classical key exchange agrees with them.
func TestSummary(t *testing.T) {
	pq := ikereport.AlgorithmReport{Name: "ML-KEM-768", Primitives: []string{"ML-KEM-768"}}
	yes, no := true, false
	accepting := func(required, preferred *bool, ikev1 bool) *ikereport.Report {
		return &ikereport.Report{IKEv2Supported: true, IKEv1Detected: ikev1, PostQuantumRequired: required, PostQuantumPreferred: preferred,
			KeyEstablishment: []ikereport.AlgorithmReport{ikereport.DescribeKeyEstablishment(20)}, PostQuantumKeyEstablishment: []ikereport.AlgorithmReport{pq}}
	}
	const ready, notReady = "Ready (authentication not checked)", "Key establishment not ready"
	cases := []struct {
		name                     string
		report                   *ikereport.Report
		keyEstablishment, status string
	}{
		{"required", accepting(&yes, nil, false), "PQ only (ML-KEM-768 required)", ready},
		{"required, with IKEv1", accepting(&yes, nil, true), "PQ with fallback (ML-KEM-768 required by IKEv2", ready},
		{"optional, and chosen", accepting(&no, &yes, false), "PQ with fallback (ML-KEM-768;", ready},
		{"optional, and not chosen", accepting(&no, &no, false), "Classical preferred (accepts ML-KEM-768,", notReady},
		{"optional, choice not known", accepting(&no, nil, false), "Unknown (accepts ML-KEM-768,", "Unknown"},
		{"not checked", accepting(nil, nil, false), "Unknown (accepts ML-KEM-768,", "Unknown"},
		{"IKEv2 without it", &ikereport.Report{IKEv2Supported: true}, "No PQ", notReady},
		{"IKEv1 only", &ikereport.Report{IKEv1Detected: true}, "No PQ", notReady},
		{"no answer", &ikereport.Report{}, "Unknown", "Unknown"},
	}
	for _, c := range cases {
		summary := Subject{}.Summary(&netreport.Service{IKE: c.report})
		if !strings.HasPrefix(summary.KeyEstablishment.String(), c.keyEstablishment) || summary.Status.String() != c.status {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, summary.KeyEstablishment.String(), summary.Status.String(), c.keyEstablishment, c.status)
		}
	}
}

// TestAnswersInSentences: the answers on ML-KEM, and what the server said in IKEv1,
// for each thing the scan can find.
func TestAnswersInSentences(t *testing.T) {
	yes, no := true, false
	for got, want := range map[string]string{
		requiredSentence(&yes): "Clients cannot connect without ML-KEM.",
		requiredSentence(&no):  "Clients can connect without ML-KEM.",
		requiredSentence(nil):  "Dernspur could not tell whether clients can connect without ML-KEM.",
		chosenSentence(true):   "ML-KEM is chosen if the client prefers it.",
		chosenSentence(false):  "ML-KEM is not chosen, even if the client prefers it.",
		ikev1Answer(&ikereport.Report{IKEv1: "x", IKEv1Detected: true}): "yes",
		ikev1Answer(&ikereport.Report{IKEv1: ikereport.IKEv1Refused}):   "not known. The server answered, but accepted nothing offered. IKEv1 may be switched off, or may use other algorithms.",
		ikev1Answer(&ikereport.Report{IKEv1: "not detected"}):           "not detected",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// TestBestFirst: the signature hashes are listed as the other tables are, one that is not
// known last, and the report itself is not changed.
func TestBestFirst(t *testing.T) {
	sent := []ikereport.AlgorithmReport{{Name: "SHA-1"}, {Name: "unknown hash 9"}, {Name: "SHA2-256"}, {Name: "SHA2-512"}}
	names := []string{}
	for _, a := range bestFirst(sent) {
		names = append(names, a.Name)
	}
	if got := strings.Join(names, ", "); got != "SHA2-512, SHA2-256, SHA-1, unknown hash 9" || sent[0].Name != "SHA-1" {
		t.Errorf("got %s, sent %v", got, sent)
	}
}
