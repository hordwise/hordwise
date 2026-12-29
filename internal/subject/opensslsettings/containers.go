package opensslsettings

// The openssl.cnf files of images and containers that have settings for every TLS
// connection, each file an entry of its own.

import (
	"github.com/dernspur/dernspur/internal/data/opensslrules"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/subject"
)

// containerParts gives a part for each file that rules post-quantum key exchange
// out.
func containerParts(report *machinereport.Report) []machinereport.PQPart {
	parts := []machinereport.PQPart{}
	for _, c := range report.ContainerOpenSSLConfigs {
		restriction, found := opensslrules.Restricts(c.DefaultSettings)
		if !found {
			continue
		}
		what := "OpenSSL configuration"
		if c.Container != "" {
			what = configOf(c.Programs, c.Container)
		}
		parts = append(parts, machinereport.PQPart{Protocol: machinereport.AnswerTLS, Name: "OpenSSL configuration", What: what, Path: c.Path, Item: c.Container,
			PostQuantum: machinereport.ReadyNo, Why: restriction.Why + ", for programs that do not set their own" + subject.ToFix(report.Trust, "remove the line, or "+restriction.Fix)})
	}
	return parts
}

// containerProperties gives a property of the machine for each of them, in the CBOM.
func containerProperties(report *machinereport.Report) []subject.Property {
	properties := []subject.Property{}
	for _, c := range report.ContainerOpenSSLConfigs {
		if restriction, found := opensslrules.Restricts(c.DefaultSettings); found {
			properties = append(properties, subject.Property{Name: "dernspur:openssl-container-config", Value: c.Path + inContainer(c.Container) + ": " + restriction.Why})
		}
	}
	return properties
}
