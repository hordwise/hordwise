package certread

import (
	"crypto/x509"
	"encoding/asn1"
	"strings"
	"testing"
)

func TestDataUses(t *testing.T) {
	efs, recovery, documents := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 4}, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 4, 1}, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 80, 1}
	keyRecovery, agent, ike := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 11}, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 6}, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 8, 2, 2}
	email := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection}
	for name, c := range map[string]struct {
		certificate x509.Certificate
		want        string
	}{
		"EFS, as Windows makes it": {x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{efs}}, "EFS"},
		"EFS recovery":             {x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{recovery}}, "EFS recovery"},
		"documents, and email":     {x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{documents}, ExtKeyUsage: email, KeyUsage: x509.KeyUsageKeyEncipherment}, "document (CMS), email (S/MIME)"},
		"Always Encrypted":         {x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{ike, keyRecovery}}, "key recovery (Always Encrypted)"},
		"key recovery agent":       {x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{agent}, KeyUsage: x509.KeyUsageKeyEncipherment}, "key recovery agent"},
		"an authority's recovery":  {x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{keyRecovery, agent}, IsCA: true}, ""},
		"IPsec alone":              {x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{ike}}, ""},
		"email with key agreement": {x509.Certificate{ExtKeyUsage: email, KeyUsage: x509.KeyUsageKeyAgreement}, "email (S/MIME)"},
		"email, signing only":      {x509.Certificate{ExtKeyUsage: email, KeyUsage: x509.KeyUsageDigitalSignature}, ""},
		"an authority that may":    {x509.Certificate{ExtKeyUsage: email, IsCA: true}, ""},
		"a server":                 {x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageKeyEncipherment}, ""},
		"a server, and email":      {x509.Certificate{ExtKeyUsage: append([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, email...), KeyUsage: x509.KeyUsageKeyEncipherment}, ""},
		"no purpose":               {x509.Certificate{KeyUsage: x509.KeyUsageKeyEncipherment}, ""},
	} {
		if got := strings.Join(DataUses(&c.certificate), ", "); got != c.want {
			t.Errorf("%s: got %q", name, got)
		}
	}
}
