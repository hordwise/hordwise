package scanner

// AnyDesk takes direct connections with ordinary TLS, on port 7070 unless another is chosen, and
// says nothing else about itself. What tells it is the certificate that it makes for itself when it
// first starts, which has the same name on every computer.

import (
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
)

const (
	// anyDeskService is AnyDesk's name in a report, in the form of webService.
	anyDeskService = "AnyDesk (TLS)"
	// anyDeskCertificate is the subject, and the issuer, of AnyDesk's own certificate.
	anyDeskCertificate = "CN=AnyDesk Client"
)

// nameAnyDesk names a TLS server as AnyDesk if its certificate is AnyDesk's own, and says whether it
// did. A name taken from the port alone gives way to it, as the certificate says more. A server that
// answered an HTTPS request is a web server, whatever its certificate says.
func nameAnyDesk(report *netreport.Service, port string) bool {
	if report.TLS == nil || report.HTTPS != nil && report.HTTPS.Status != "" {
		return false
	}
	for _, certificate := range report.TLS.Certificates {
		if certificate.Subject != anyDeskCertificate || certificate.Issuer != anyDeskCertificate {
			continue
		}
		report.ProtocolDetection = strings.TrimSuffix(report.ProtocolDetection, assumedFrom(report.ProtocolName, port)) +
			"; named AnyDesk because of its certificate"
		report.ProtocolName = anyDeskService
		return true
	}
	return false
}
