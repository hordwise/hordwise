package judgement

import "testing"

// TestOverall: the key exchange decides first, and the policy decides whether
// a classical certificate will do.
func TestOverall(t *testing.T) {
	standard, strict := Trust{}.WithCertificates(true), Trust{}.WithCertificates(false)
	for _, c := range []struct{ keyEstablishment, certificate, standard, strict string }{
		{NoPQ, ProofPostQuantum, KeyEstablishmentNotReady, KeyEstablishmentNotReady},
		{EncryptionOptional, ProofPostQuantum, KeyEstablishmentNotReady, KeyEstablishmentNotReady},
		{ClassicalPreferred, ProofClassical, KeyEstablishmentNotReady, KeyEstablishmentNotReady},
		{PQInSome, ProofClassical, KeyEstablishmentNotReady, KeyEstablishmentNotReady},
		{Unknown, ProofPostQuantum, Unknown, Unknown},
		{PQWithFallback, ProofClassical, Ready, CertificateNotReady},
		{PQWithFallback, ProofBoth, Ready, Ready},
		{PQOnly, ProofPostQuantum, Ready, Ready},
		{PQOnly, ProofNotChecked, Ready + " (authentication not checked)", Unknown + " (authentication not checked)"},
		{PQOnly, Unknown, Ready + " (authentication not checked)", Unknown + " (authentication not checked)"},
		{PQInAll, ProofSome, Ready, CertificateNotReady},
		{PQInAll, ProofNoneFound, Ready, Ready},
		{PQOnly, "", Ready, Ready},
		{NoneFound, ProofNoneFound, NoneFound, NoneFound},
		{NoneFound, ProofPostQuantum, NoneFound, NoneFound},
		{NoneFound, ProofClassical, NoneFound, CertificateNotReady},
		{NoneFound, Unknown, NoneFound, NoneFound},
	} {
		for trust, want := range map[*Trust]string{&standard: c.standard, &strict: c.strict} {
			got := trust.Summarise(Line{State: c.keyEstablishment}, Line{State: c.certificate}).Status.String()
			if got != want {
				t.Errorf("%s and %s (classical allowed %v): got %q, want %q", c.keyEstablishment, c.certificate, trust.AllowsClassicalAuthentication(), got, want)
			}
		}
	}
}
