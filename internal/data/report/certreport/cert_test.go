package certreport

import "testing"

func TestWords(t *testing.T) {
	if got := CertificateFileItem(CertificateFile{Path: "/a.crt", Subject: "CN=a"}); got != "Certificate file /a.crt (a)" {
		t.Errorf("a file: %q", got)
	}
	if got := CertificateFileItem(CertificateFile{Path: "HKCU", Store: "My", Subject: "CN=a"}); got != "Certificate in Windows store My (a)" {
		t.Errorf("a store: %q", got)
	}
}
