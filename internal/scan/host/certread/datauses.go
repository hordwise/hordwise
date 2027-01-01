package certread

import (
	"crypto/x509"
	"slices"

	"github.com/hordwise/hordwise/internal/data/report/certreport"
)

// dataUsesByOID are the purposes (extended key usages) whose certificates open files, disks or other keys.
var dataUsesByOID = map[string]string{
	"1.3.6.1.4.1.311.10.3.4":   certreport.DataUseEFS,
	"1.3.6.1.4.1.311.10.3.4.1": certreport.DataUseEFSRecovery,
	"1.3.6.1.4.1.311.67.1.1":   certreport.DataUseBitLocker,
	"1.3.6.1.4.1.311.67.1.2":   certreport.DataUseBitLockerRecovery,
	"1.3.6.1.4.1.311.80.1":     certreport.DataUseDocuments,
	"1.3.6.1.4.1.311.10.3.11":  certreport.DataUseKeyRecovery,
	"1.3.6.1.4.1.311.21.6":     certreport.DataUseRecoveryAgent,
}

// encryptingUsages are the key usages that let a key open what was encrypted for it.
const encryptingUsages = x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageKeyAgreement

// DataUses lists which data a certificate's key opens (the certreport.DataUse... names), by what
// the certificate says it is for. It is empty for one that only proves who somebody is: an email
// certificate can be for signing alone, which its key usage says. A certificate without a key
// usage, such as the one Windows makes for EFS, may be used for all its purposes.
//
// A server's certificate does not count for email, whatever else it lists: nobody encrypts a
// message to it. One that gives no purpose, or "any", is not counted, as nothing shows that it protects data.
func DataUses(c *x509.Certificate) []string {
	if c.IsCA || c.KeyUsage != 0 && c.KeyUsage&encryptingUsages == 0 {
		return nil
	}
	uses := []string{}
	for _, oid := range c.UnknownExtKeyUsage {
		if use := dataUsesByOID[oid.String()]; use != "" {
			uses = append(uses, use)
		}
	}
	for _, usage := range c.ExtKeyUsage {
		if usage == x509.ExtKeyUsageEmailProtection && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
			uses = append(uses, certreport.DataUseEmail)
		}
	}
	return uses
}
