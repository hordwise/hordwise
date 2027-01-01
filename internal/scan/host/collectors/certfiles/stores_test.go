package certfiles_test

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/scan/host/certificates"
	"github.com/hordwise/hordwise/internal/scan/host/certread"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/certfiles"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/truststore"
	"github.com/hordwise/hordwise/internal/subject/list"
)

func TestStoreCertificates(t *testing.T) {
	intermediate, _, _ := testCertificate(t, "Issuing CA")
	trustedRoot, _, _ := testCertificate(t, "Trusted Root")
	machine, _, _ := testCertificate(t, "web.example")
	found := []certificates.StoreCertificate{
		{Store: `HKLM\SOFTWARE\Microsoft\SystemCertificates\REQUEST`, Name: "Certificate Enrollment Requests",
			Certificate: intermediate, Key: certificates.KeySoftware, Provider: "Microsoft Software Key Storage Provider"},
		{Store: `HKLM\SOFTWARE\Microsoft\SystemCertificates\SmartCardRoot`, Name: "Smart Card Trusted Roots", Certificate: trustedRoot, Key: certificates.KeyNone},
		{Store: `HKLM\SOFTWARE\Microsoft\SystemCertificates\TrustedPeople`, Name: "Trusted People", Certificate: machine, Key: certificates.KeyNone},
		{Store: `HKLM\SOFTWARE\Microsoft\SystemCertificates\CA`, Name: "Intermediate Certification Authorities", NotRead: "could not read the certificate"},
	}
	report := &machinereport.Report{Certificates: []certreport.MachineCertificate{{SHA256Fingerprint: certread.Fingerprint(machine)}}}
	trusted := &truststore.Result{Stores: []truststore.Store{{Certificates: []*x509.Certificate{trustedRoot}}}}
	certfiles.AddStoreCertificates(report, found, trusted, time.Now())
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)

	if len(report.Problems) != 1 || report.Problems[0] != certfiles.StoresNotRead(1) {
		t.Errorf("problems: %q", report.Problems)
	}
	if len(report.StoreCertificates) != 2 || report.StoreCertificates[1].NotRead == "" {
		t.Fatalf("listed: %+v", report.StoreCertificates)
	}
	c := report.StoreCertificates[0]
	if c.Store != "Certificate Enrollment Requests" || c.Format != "Windows certificate store" || c.Owner != "machine" ||
		c.PrivateKey != certificates.KeySoftware+" (Microsoft Software Key Storage Provider)" || class(report, certreport.PartCertificateFileKey, c.SHA256Fingerprint) == "" {
		t.Errorf("entry: %+v", c)
	}
	if len(report.StoreCertificatesLeftOut) != 2 || report.StoreCertificatesLeftOut[0].Reason != certfiles.LeftTrusted ||
		report.StoreCertificatesLeftOut[1].Reason != certfiles.LeftMachine {
		t.Errorf("left out: %+v", report.StoreCertificatesLeftOut)
	}
	if certreport.CertificateFileItem(c) != "Certificate in Windows store Certificate Enrollment Requests (Issuing CA)" {
		t.Errorf("item: %s", certreport.CertificateFileItem(c))
	}
}

// TestDataCertificateIsListedTwice: one that protects data is listed even if the machine also
// has it among its own certificates, which are judged for another use.
func TestDataCertificateIsListedTwice(t *testing.T) {
	certificate, _, _ := testCertificate(t, "unlock.example")
	report := &machinereport.Report{Certificates: []certreport.MachineCertificate{{SHA256Fingerprint: certread.Fingerprint(certificate)}}}
	certfiles.AddStoreCertificates(report, []certificates.StoreCertificate{
		{Name: certreport.StoreNetworkUnlock, Certificate: certificate}, {Name: "Trusted People", Certificate: certificate}}, nil, time.Now())
	if len(report.StoreCertificates) != 1 || report.StoreCertificates[0].Store != certreport.StoreNetworkUnlock || len(report.StoreCertificatesLeftOut) != 1 {
		t.Errorf("got %+v, left out %+v", report.StoreCertificates, report.StoreCertificatesLeftOut)
	}
}
