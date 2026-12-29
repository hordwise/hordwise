package servicesettings

// vsftpd. It has no setting for key exchange groups, so only switching TLS
// 1.3 off can rule ML-KEM out; by default it accepts what OpenSSL does (tried
// with 3.0.5).
//
// Builds spell the version switches differently: "ssl_tlsv1_3" (Red Hat's) or
// "ssl_tlsv13" (FreeBSD's, whose manual gives the other). A build refuses to
// start with the spelling it does not know, so both are read as meant.

import (
	"github.com/dernspur/dernspur/internal/data/report/servicereport"
	"github.com/dernspur/dernspur/internal/data/servicerules"
)

var vsftpd = service{
	names:   []string{servicereport.Vsftpd},
	ciphers: listIn("ssl_ciphers"),
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if servicerules.VsftpdVersions[s.Name] == "TLSv1.3" && !servicerules.IsOn(s.Value) {
			return noTLS13, "set it to `YES`, or remove the line"
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if version, known := servicerules.VsftpdVersions[s.Name]; known && servicerules.IsOn(s.Value) {
			return []string{version}
		}
		return nil
	},
}
