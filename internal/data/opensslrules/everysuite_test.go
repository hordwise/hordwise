package opensslrules

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// TestEverySuiteOfOpenSSL: a scan asks for every suite OpenSSL can use, apart from those
// with a pre-shared key or a password. The two tables were written apart, so what a name
// says about key exchange and authentication is compared too.
func TestEverySuiteOfOpenSSL(t *testing.T) {
	known := map[uint16]tlsreport.CipherSuiteInfo{}
	for _, suite := range tlsreport.LegacyCipherSuites {
		if _, twice := known[suite.ID]; twice {
			t.Errorf("%#04x is listed twice", suite.ID)
		}
		known[suite.ID] = suite
	}
	exchange := map[string]string{"DH": "DHE", "ECDH": "ECDHE", "RSA": "RSA"}
	authentication := map[string]string{"RSA": "RSA", "ECDSA": "ECDSA", "DSS": "DSA", "None": "none"}
	for _, c := range ciphers() {
		if strings.Contains(c.exchange, "PSK") || strings.Contains(c.exchange, "SRP") {
			continue
		}
		suite, found := known[c.ID]
		if !found {
			t.Errorf("%#04x %s is not in tlsreport.LegacyCipherSuites", c.ID, c.Name)
			continue
		}
		if suite.KeyEstablishment != exchange[c.exchange] || suite.Authentication != authentication[c.authentication] {
			t.Errorf("%s is %s with %s, and OpenSSL's %s is %s with %s", suite.Name, suite.KeyEstablishment, suite.Authentication, c.Name, c.exchange, c.authentication)
		}
		// The cipher and its key size, as both names have them.
		for _, word := range []string{"CAMELLIA", "ARIA", "SEED", "RC4", "AES", "CCM8", "GCM", "256", "CHACHA20"} {
			ours := strings.ReplaceAll(strings.Split(suite.Name, "_WITH_")[1], "CCM_8", "CCM8")
			if word != "256" && strings.Contains(c.Name, word) != strings.Contains(ours, word) {
				t.Errorf("%s and OpenSSL's %s differ in %s", suite.Name, c.Name, word)
			}
		}
		if size := c.keySize(); (size == 128 || size == 256) && strings.Contains(suite.Name, "_256_") != (size == 256) && !strings.Contains(suite.Name, "CHACHA20") {
			t.Errorf("%s has another key size than OpenSSL's %s, %d", suite.Name, c.Name, size)
		}
	}
	// Some old servers refuse an offer of 128 suites or more. Ten are kept free, for
	// TLS 1.3's and the signals that are sent as if they were suites.
	if count := len(known); count > 118 {
		t.Errorf("%d suites are offered, which some old servers refuse", count)
	}
}
