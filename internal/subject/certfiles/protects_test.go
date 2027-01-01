package certfiles_test

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// TestCertificatesThatProtectData: a certificate that opens disks or files is a risk today,
// expired or not, while the same one in another store is judged as proof of who somebody is.
func TestCertificatesThatProtectData(t *testing.T) {
	in := func(store string, expired bool) certreport.CertificateFile {
		return certreport.CertificateFile{Path: "HKLM", Store: store, Subject: "CN=agent", SHA256Fingerprint: "fp", SelfSigned: true, Expired: expired,
			PublicKey: &certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}, SignatureAlgorithm: "SHA1-RSA"}
	}
	for _, store := range []string{certreport.StoreEFSRecovery, certreport.StoreBitLockerRecovery, certreport.StoreNetworkUnlock} {
		for _, expired := range []bool{false, true} {
			other := in("Intermediate Certification Authorities", false)
			report := &machinereport.Report{StoreCertificates: []certreport.CertificateFile{in(store, expired), other}}
			report.Verdicts = policy.Default(list.All()).JudgeHost(report)
			if got := class(report, certreport.PartCertificateFileKey, certreport.CertificateFileKeyItem(in(store, expired))); got != policy.NonCompliant {
				t.Errorf("%s, expired %v: %q", store, expired, got)
			}
			if got := class(report, certreport.PartCertificateFileKey, certreport.CertificateFileKeyItem(other)); got == policy.NonCompliant || got == "" {
				t.Errorf("the same certificate in another store: %q", got)
			}
			if lines := strings.Join(report.Verdicts.NonCompliant.Lines(), "\n"); !strings.Contains(lines, "Certificate in Windows store "+store) {
				t.Errorf("no finding for %s: %s", store, lines)
			}
		}
	}
}

// TestPurposeProtectsData: the certificate of somebody who uses EFS is in the Trusted People store,
// beside others that only say who somebody is. What it is for decides.
func TestPurposeProtectsData(t *testing.T) {
	for uses, risk := range map[string]bool{"": false, certreport.DataUseEFS: true} {
		c := certreport.CertificateFile{Path: "HKLM", Store: "Trusted People", Subject: "CN=ann", SHA256Fingerprint: "fp", SelfSigned: true,
			PublicKey: &certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}, SignatureAlgorithm: "SHA1-RSA"}
		if uses != "" {
			c.DataUses = []string{uses}
		}
		report := &machinereport.Report{StoreCertificates: []certreport.CertificateFile{c}}
		report.Verdicts = policy.Default(list.All()).JudgeHost(report)
		got := class(report, certreport.PartCertificateFileKey, certreport.CertificateFileKeyItem(c))
		if (got == policy.NonCompliant) != risk || got == "" {
			t.Errorf("for %q: %q", uses, got)
		}
	}
}
