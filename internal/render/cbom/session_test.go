package cbom

import (
	"reflect"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// TestSessionFeatureProperties checks that each feature goes on the
// protocol version it was tested with, and that untested ones are left
// out.
func TestSessionFeatureProperties(t *testing.T) {
	yes, no := true, false
	f := &tlsreport.SessionFeatures{
		TestedWith:           "TLS 1.2",
		ExtendedMasterSecret: &yes,
		SecureRenegotiation:  &yes,
		Compression:          "none",
		SessionTickets:       &no,
		OCSPStapling:         &yes,
		OCSPTestedWith:       "TLS 1.3",
	}
	got := sessionFeatureProperties(f, "TLS 1.2")
	want := []Property{
		{"hordwise:extended-master-secret", "yes"},
		{"hordwise:secure-renegotiation", "yes"},
		{"hordwise:compression", "none"},
		{"hordwise:session-tickets", "no"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("TLS 1.2: got %v, want %v", got, want)
	}
	if got := sessionFeatureProperties(f, "TLS 1.3"); !reflect.DeepEqual(got, []Property{{"hordwise:ocsp-stapling", "yes"}}) {
		t.Errorf("TLS 1.3: got %v", got)
	}
	if got := sessionFeatureProperties(nil, "TLS 1.2"); len(got) != 0 {
		t.Errorf("no features: got %v", got)
	}

	// A server with CBC suites was asked about encrypt-then-MAC too, and a
	// question it was not asked has no answer.
	if got := sessionFeatureProperties(&tlsreport.SessionFeatures{TestedWith: "TLS 1.1", EncryptThenMAC: &no}, "TLS 1.1"); !reflect.DeepEqual(got, []Property{{"hordwise:encrypt-then-mac", "no"}}) {
		t.Errorf("TLS 1.1: got %v", got)
	}
	client := clientSessionFeatureProperties(tlsreport.ClientSessionFeatures{ExtendedMasterSecret: true, Compression: []string{"none"}})
	if client[0] != (Property{"hordwise:extended-master-secret", "offered"}) || client[2] != (Property{"hordwise:encrypt-then-mac", "not offered"}) ||
		client[len(client)-1] != (Property{"hordwise:compression", "offered: none"}) {
		t.Errorf("client: got %v", client)
	}
}
