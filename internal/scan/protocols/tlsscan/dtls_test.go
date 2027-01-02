package tlsscan

import (
	"slices"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// TestDTLSNamesWhereCertificatesWereSent: a DTLS report said that the certificate was sent in TLS 1.1
// (NetScaler 14.1, 2027-01-02).
func TestDTLSNamesWhereCertificatesWereSent(t *testing.T) {
	report := &tlsreport.Report{Certificates: []tlsreport.CertificateReport{{SeenDuring: []string{
		"TLS 1.1 handshake, RSA authentication", "TLS 1.2 handshake, ECDSA authentication", "standard connection (TLS 1.3)",
		"DTLS 1.3 handshake read by Hordwise", "another"}}}}
	ConvertToDTLS(report)
	want := []string{"DTLS 1.0 handshake, RSA authentication", "DTLS 1.2 handshake, ECDSA authentication", "standard connection (DTLS 1.3)",
		"DTLS 1.3 handshake read by Hordwise", "another"}
	if got := report.Certificates[0].SeenDuring; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
