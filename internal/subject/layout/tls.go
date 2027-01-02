package layout

// The sections of a TLS report. Every subject that produces one (a plain
// TLS server, STARTTLS, QUIC, DTLS, VNC, SQL Server ...) draws it with
// these, so it looks the same wherever it comes from.

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// formatDate writes a time as a date.
func formatDate(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}

// describeKey describes a certificate's public key: "RSA 2048 bits" or
// "ECDSA P-256".
func describeKey(key certinfo.PublicKeyReport) string {
	return certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve)
}

// isDTLS is true for a report made by the DTLS scanner, whose versions are
// named "DTLS 1.2" and so on.
func isDTLS(report *tlsreport.Report) bool {
	for _, version := range report.ProtocolVersions {
		if strings.HasPrefix(version.Version, "DTLS ") {
			return true
		}
	}
	return false
}

// family is "DTLS" for a report made by the DTLS scanner, or else "TLS".
func family(report *tlsreport.Report) string {
	if isDTLS(report) {
		return "DTLS"
	}
	return "TLS"
}

// CipherSuitesSection starts the CIPHER SUITES section of a report on TLS or DTLS
// (family), with the sentence that says what a cipher suite is.
func CipherSuitesSection(d subject.Drawing, family string) {
	d.Section("CIPHER SUITES", "A cipher suite is a set of algorithms that protects a connection. "+
		"In "+family+" 1.2 and older, it also decides how keys are established and which type of certificate key is used. "+
		"In "+family+" 1.3, those are chosen separately.")
}

// TLSIdentity writes the identity rows of a TLS report: the server
// name sent, if any, and any rows of another protocol around it (more).
func TLSIdentity(d subject.Drawing, report *tlsreport.Report, more [][]string) {
	rows := more
	if report != nil && report.ServerNameSent != "" {
		rows = append(rows, []string{"Server name sent:", report.ServerNameSent})
	}
	if len(rows) > 0 {
		d.Gap()
		d.Table(0, rows)
	}
}

// TLSDetails writes the detail sections of a TLS report, from
// PROTOCOL VERSIONS to CERTIFICATES.
func TLSDetails(d subject.Drawing, report *tlsreport.Report, v *judgement.Report) {
	tlsDetails(d, report, v, "")
}

// OpenVPNDetails is TLSDetails for an OpenVPN server, whose certificate nearly always
// comes from an authority made for that VPN alone.
func OpenVPNDetails(d subject.Drawing, report *tlsreport.Report, v *judgement.Report) {
	tlsDetails(d, report, v, "This is normal for OpenVPN, which usually has a private certificate authority.")
}

// tlsDetails is TLSDetails. unknownAuthority is a sentence to add where a certificate
// comes from an authority that the scanning machine does not know, or "".
func tlsDetails(d subject.Drawing, report *tlsreport.Report, v *judgement.Report, unknownAuthority string) {
	// A DTLS report is a TLS one with the versions renamed, so its
	// headings use the DTLS names too, and a DTLS 1.3 section the server
	// has nothing for is left out (few servers offer DTLS 1.3).
	name, older := "TLS", "TLS 1.2 and older"
	dtls := isDTLS(report)
	if dtls {
		name, older = "DTLS", "DTLS 1.2 and older"
	}

	// Protocol versions. Only supported versions are classified. The report
	// holds them oldest first; they are shown newest first, like the other
	// sections.
	VersionsSection(d, name, "the scan looked for", name+" 1.3")
	rows := [][]string{}
	for i := len(report.ProtocolVersions) - 1; i >= 0; i-- {
		version := report.ProtocolVersions[i]
		accepted := d.YesNo(version.Supported)
		switch {
		case version.Unanswered:
			accepted = "no answer" // PROBLEMS says what that may mean
		case !version.Supported && report.WhyNoTLSYet() != "":
			accepted = "not known" // TLS never started, so "no" would claim too much
		}
		rows = append(rows, []string{version.Version, accepted, d.VerdictCell(v.Of(tlsreport.PartVersion, version.Version))})
	}
	d.NamedTable(2, []string{"VERSION", "ACCEPTED", d.VerdictColumn()}, rows)

	// Key exchange.
	d.Section("KEY ESTABLISHMENT", "")
	if !dtls || len(report.KeyEstablishment.TLS13Groups) > 0 {
		d.Subheading(name + " 1.3 groups")
		if report.KeyEstablishment.TLS13GroupsPreference == tlsreport.PreferenceServer {
			// Unlike the other lists, the server's order may not decide: OpenSSL 3.5, for
			// one, uses a group lower down if the client sent a key for that one only.
			d.Note("This is the server's order of priority. A client can send a key for one group in advance, " +
				"and the server may then use that group to save time.")
		} else {
			orderNote(d, report.KeyEstablishment.TLS13GroupsPreference)
		}
		GroupTable(d, report.KeyEstablishment.TLS13Groups, v, tlsreport.PartTLS13Group)
	}

	d.Subheading(older + ": ECDHE curves")
	orderNote(d, report.KeyEstablishment.TLS12ECDHECurvesPreference)
	GroupTable(d, report.KeyEstablishment.TLS12ECDHECurves, v, tlsreport.PartECDHECurve)

	d.Subheading(older + ": DHE prime sizes")
	rows = [][]string{}
	for _, group := range report.KeyEstablishment.TLS12DHEGroups {
		rows = append(rows, []string{fmt.Sprintf("%d bits", group.Bits), typeCell(tlsreport.TypeFiniteField), d.VerdictCell(WithoutOwnName(v.Of(tlsreport.PartDHEGroup, tlsreport.DHEGroupItem(group.Bits)), group.Primitives))})
	}
	d.NamedTable(4, []string{"SIZE", "TYPE", d.VerdictColumn()}, rows)

	d.Subheading(older + ": other")
	drawRSAKeyTransport(d, d.YesNo(report.KeyEstablishment.TLS12RSAKeyTransport), v)

	drawSuites(d, report, v)

	// Signature schemes.
	d.Section("SIGNATURE SCHEMES", "")
	// A scan that saw no certificate, and no sign of one, cannot say what kind it is.
	if len(report.Certificates)+len(report.SignatureSchemes.TLS13)+len(report.SignatureSchemes.TLS12) > 0 {
		d.Note(signatureNote(report.SignatureSchemes.TLS13))
	}
	if !dtls || len(report.SignatureSchemes.TLS13) > 0 {
		d.Subheading(name + " 1.3")
		d.NamedTable(4, []string{"NAME", "ID", d.VerdictColumn()}, schemeRows(d, family(report), report.SignatureSchemes.TLS13, v, tlsreport.PartTLS13SignatureScheme))
	}
	d.Subheading(name + " 1.2")
	d.NamedTable(4, []string{"NAME", "ID", d.VerdictColumn()}, schemeRows(d, family(report), report.SignatureSchemes.TLS12, v, tlsreport.PartTLS12SignatureScheme))

	drawCertificates(d, report, v, unknownAuthority)
}

// QUICDetails is TLSDetails for a QUIC service, which always uses TLS 1.3: there are no
// tables for older versions, and none for the signature schemes, which the scan does
// not test. Without a connection there is nothing to list, and "no" would claim what
// the scan cannot know.
func QUICDetails(d subject.Drawing, report *tlsreport.Report, v *judgement.Report) {
	VersionsSection(d, "TLS", "the scan looked for", "TLS 1.3")
	rows, connected := [][]string{}, false
	for _, version := range report.ProtocolVersions {
		accepted := "yes"
		switch {
		case version.Supported:
			connected = true
		case slices.ContainsFunc(report.Problems, tlsreport.SaysNoQUICAnswer):
			accepted = "no answer"
		default:
			accepted = "not known"
		}
		rows = append(rows, []string{version.Version, accepted, d.VerdictCell(v.Of(tlsreport.PartVersion, version.Version))})
	}
	d.NamedTable(2, []string{"VERSION", "ACCEPTED", d.VerdictColumn()}, rows)
	if !connected {
		return
	}

	d.Section("KEY ESTABLISHMENT", "")
	d.Subheading("TLS 1.3 groups")
	if len(report.KeyEstablishment.TLS13Groups) > 1 && report.KeyEstablishment.TLS13GroupsPreference == tlsreport.PreferenceUnknownFirst {
		d.Note("The server chose the first group when it was offered them all. The others are in Hordwise's own order, best first.")
	}
	GroupTable(d, report.KeyEstablishment.TLS13Groups, v, tlsreport.PartTLS13Group)
	drawSuites(d, report, v)
	d.Section("SIGNATURE SCHEMES", "")
	if len(report.Certificates) > 0 {
		d.Note(signatureNote(certificateSchemes(report)))
	}
	d.Note("A QUIC scan does not test signature schemes.")
	drawCertificates(d, report, v, "")
}

// VNCDetails is TLSDetails for the TLS inside VNC. The scan makes one handshake or two, as
// VNC servers block an address that keeps connecting. It sees what the server chose, and
// what is not there was not tested, where TLSDetails would say that it is not accepted.
func VNCDetails(d subject.Drawing, report *tlsreport.Report, v *judgement.Report) {
	const notTested = "Not tested."
	VersionsSection(d, "TLS", "the server chose", "TLS 1.3")
	rows := [][]string{}
	for _, version := range slices.Backward(report.ProtocolVersions) { // newest first
		rows = append(rows, []string{version.Version, d.YesNo(version.Supported), d.VerdictCell(v.Of(tlsreport.PartVersion, version.Version))})
	}
	d.NamedTable(2, []string{"VERSION", "ACCEPTED", d.VerdictColumn()}, rows)

	keys := report.KeyEstablishment
	d.Section("KEY ESTABLISHMENT", "")
	d.Subheading("TLS 1.3 groups")
	if len(keys.TLS13Groups) > 0 {
		GroupTable(d, keys.TLS13Groups, v, tlsreport.PartTLS13Group)
	} else {
		d.NoteAt(4, "The server did not choose TLS 1.3.")
	}
	d.Subheading("TLS 1.2 and older: ECDHE curves")
	if len(keys.TLS12ECDHECurves) > 0 {
		GroupTable(d, keys.TLS12ECDHECurves, v, tlsreport.PartECDHECurve)
	} else {
		d.NoteAt(4, notTested)
	}
	d.Subheading("TLS 1.2 and older: DHE prime sizes")
	d.NoteAt(4, notTested)
	d.Subheading("TLS 1.2 and older: other")
	accepted := "not tested"
	if keys.TLS12RSAKeyTransport {
		accepted = d.YesNo(true)
	}
	drawRSAKeyTransport(d, accepted, v)

	drawSuites(d, report, v)
	d.Section("SIGNATURE SCHEMES", "")
	if len(report.Certificates) > 0 {
		d.Note(signatureNote(certificateSchemes(report)))
	}
	d.Note("A VNC scan does not test signature schemes.")
	drawCertificates(d, report, v, "")
}

// drawRSAKeyTransport writes the table that says whether RSA key transport is accepted.
func drawRSAKeyTransport(d subject.Drawing, accepted string, v *judgement.Report) {
	verdict := WithoutOwnName(v.Of(tlsreport.PartRSAKeyTransport, tlsreport.RSAKeyTransportItem), []string{tlsreport.RSAKeyTransport})
	d.NamedTable(4, []string{"NAME", "ACCEPTED", d.VerdictColumn()}, [][]string{{tlsreport.RSAKeyTransportItem, accepted, d.VerdictCell(verdict)}})
}

// drawSuites writes the cipher suites, one table per version.
func drawSuites(d subject.Drawing, report *tlsreport.Report, v *judgement.Report) {
	CipherSuitesSection(d, family(report))
	if len(report.CipherSuites) == 0 {
		d.Note("None were found.")
	}
	for _, listing := range report.CipherSuites {
		d.Subheading(listing.Version)
		orderNote(d, listing.Preference)
		// TLS 1.3 chooses the key establishment and authentication apart from the
		// suite, as the section's sentence says, so its table has no columns for them.
		is13 := strings.HasSuffix(listing.Version, " 1.3")
		columns := []string{"NAME", "ID", "KEY ESTABLISHMENT", "AUTHENTICATION", d.VerdictColumn()}
		if is13 {
			columns = []string{"NAME", "ID", d.VerdictColumn()}
		}
		rows := [][]string{}
		for _, suite := range listing.Suites {
			verdict := d.VerdictCell(v.Of(tlsreport.PartCipherSuite, tlsreport.CipherSuiteItem(listing.Version, suite.Name)))
			if is13 {
				rows = append(rows, []string{suite.Name, suite.ID, verdict})
				continue
			}
			rows = append(rows, []string{suite.Name, suite.ID, SuiteKeyEstablishment(suite), SuiteAuthentication(suite), verdict})
		}
		d.NamedTable(4, columns, rows)
	}
}

// drawCertificates writes each certificate with its chain.
func drawCertificates(d subject.Drawing, report *tlsreport.Report, v *judgement.Report, unknownAuthority string) {
	d.Section("CERTIFICATES", "")
	if len(report.Certificates) == 0 {
		d.Note("None were found.")
	}
	for i, certificate := range report.Certificates {
		writeCertificate(d, i+1, certificate, v, unknownAuthority)
	}
}

// chosenSeparately stands for the key establishment and the authentication of a
// TLS 1.3 suite, in a table that has older suites too (a client's).
const chosenSeparately = "chosen separately"

// SuiteKeyEstablishment is a cipher suite's KEY ESTABLISHMENT cell. "RSA" is written in
// full, as "RSA" in the next column means a signature.
func SuiteKeyEstablishment(suite tlsreport.CipherSuiteReport) string {
	switch {
	case suite.IsTLS13():
		return chosenSeparately
	case suite.KeyEstablishment == "RSA":
		return tlsreport.RSAKeyTransportItem
	}
	return suite.KeyEstablishment
}

// SuiteAuthentication is a cipher suite's AUTHENTICATION cell.
func SuiteAuthentication(suite tlsreport.CipherSuiteReport) string {
	if suite.IsTLS13() {
		return chosenSeparately
	}
	return suite.Authentication
}

// writeCertificate writes the details of one certificate and its chain. unknownAuthority
// is as in tlsDetails.
func writeCertificate(d subject.Drawing, number int, certificate tlsreport.CertificateReport, v *judgement.Report, unknownAuthority string) {
	d.Subheading(fmt.Sprintf("Certificate %d", number))

	trusted := "yes"
	if !certificate.TrustedBySystem {
		trusted = notTrusted(certificate.VerificationError, certificate.NameNotCovered, unknownAuthority)
	}
	d.Table(4, [][]string{
		{"Subject:", d.NoneIfEmpty(certificate.Subject)},
		{"Issuer:", d.NoneIfEmpty(certificate.Issuer)},
		{"Host names:", d.NoneIfEmpty(strings.Join(certificate.DNSNames, ", "))},
		{"Valid:", formatDate(certificate.NotBefore) + " to " + formatDate(certificate.NotAfter)},
		{"Public key:", describeKey(certificate.PublicKey) + d.VerdictSuffix(v.Of(tlsreport.PartEndEntityKey, certificate.SHA256Fingerprint))},
		{"Signed with:", signatureDescription(d, certificate.SignatureAlgorithm, certificate.IssuerKey, certificate.Subject == certificate.Issuer,
			v.Of(tlsreport.PartEndEntitySignature, certificate.SHA256Fingerprint))},
		{"SHA-256:", certificate.SHA256Fingerprint},
		{"Issuer found:", issuerFound(certificate.IssuerMatch, certificate.Subject == certificate.Issuer)},
		{"Trusted:", trusted},
		{"Sent in:", strings.Join(sentIn(certificate.SeenDuring), "; ")},
	})

	// Each authority has a list like the certificate's own, not a row of a table: it
	// has two verdicts and several facts that are too long for a cell.
	for i, link := range certificate.Chain {
		selfSigned := link.Subject == link.Issuer
		heading, source := fmt.Sprintf("Certificate authority %d", i+1), "sent by the server"
		if link.FromTrustStore {
			// Said in the heading too, or readers count it among those sent.
			heading, source = heading+" (not sent by the server)", "the scanning machine's trust store"
		}
		match := link.IssuerMatch
		if link.IssuerFingerprint == "" {
			match = ""
		}
		d.Label(4, heading)
		d.Table(6, [][]string{
			{"Subject:", d.NoneIfEmpty(link.Subject)},
			{"Source:", source},
			{"Expires:", formatDate(link.NotAfter)},
			{"Public key:", describeKey(link.PublicKey) + d.VerdictSuffix(v.Of(link.KeyPart(), link.SHA256Fingerprint))},
			{"Signed with:", signatureDescription(d, link.SignatureAlgorithm, link.IssuerKey, selfSigned,
				v.Of(tlsreport.PartIntermediateSignature, link.SHA256Fingerprint))},
			{"Issuer found:", issuerFound(match, selfSigned)},
		})
	}
}

// signatureDescription describes the signature on a certificate: the
// algorithm, the key that made it if known, and its classification. A
// self-signed certificate's signature on itself is not assessed, and
// says so.
func signatureDescription(d subject.Drawing, algorithm string, issuerKey *certinfo.PublicKeyReport, selfSigned bool, verdict judgement.Verdict) string {
	if selfSigned {
		return certinfo.SignatureName(algorithm) + d.NotAssessedSuffix(SelfSignedReason)
	}
	return certinfo.SignatureText(algorithm, issuerKey) + d.VerdictSuffix(verdict)
}

// notTrusted is the "Trusted" answer for a certificate that failed the check: "no",
// and the reason as a sentence of its own.
//
// name is the name or address that the certificate is not issued for, "" if it is. Go
// stops at the first fault, and looks at the name last, which is why it is given apart.
//
// unknownAuthority is as in tlsDetails. It follows the reason that it is about.
func notTrusted(goError, name, unknownAuthority string) string {
	reason, notFor := untrustedReason(goError), ""
	if unknownAuthority != "" && saysUnknownAuthority(goError) {
		reason += ". " + strings.TrimSuffix(unknownAuthority, ".")
	}
	if name != "" {
		notFor = "it is not issued for " + name
	}
	switch {
	case notFor == "":
	case reason == "" || aboutName(goError):
		reason = notFor // in place of Go's words
	case !strings.HasPrefix(reason, "it is issued for "): // (that says which names, and which is not one)
		reason += ". It" + strings.TrimPrefix(notFor, "it")
	}
	if reason == "" {
		return "no"
	}
	first, size := utf8.DecodeRuneInString(reason)
	return "no. " + string(unicode.ToUpper(first)) + reason[size:] + "."
}

// aboutName says whether Go's error is only that the certificate has no names, or no
// addresses, to compare with.
func aboutName(goError string) bool {
	return strings.HasPrefix(goError, "x509: cannot validate certificate for ") ||
		strings.HasPrefix(goError, "x509: certificate is not valid for any names") ||
		strings.HasPrefix(goError, "x509: certificate relies on legacy Common Name")
}

// saysUnknownAuthority says whether Go's error is that the certificate leads to no
// authority that this machine trusts.
func saysUnknownAuthority(goError string) bool {
	return strings.Contains(goError, "signed by unknown authority")
}

// untrustedReason says in plain words why a certificate is not trusted.
// The reason is Go's error message ("x509: certificate signed by unknown
// authority"), which the JSON report keeps as it is; the common ones are
// reworded here, and any other loses only its "x509: " prefix.
func untrustedReason(goError string) string {
	switch {
	case saysUnknownAuthority(goError):
		return "it does not lead to a certificate authority that the scanning machine trusts"
	case strings.Contains(goError, "has expired or is not yet valid"):
		return "it has expired or is not yet valid"
	case strings.HasPrefix(goError, "x509: certificate is valid for "):
		return "it is issued for " + strings.TrimPrefix(goError, "x509: certificate is valid for ")
	}
	return strings.TrimPrefix(goError, "x509: ")
}

// issuerFound says whether, and how, the certificate that signed this
// one was found among those the server sent and this machine's roots.
func issuerFound(match string, selfSigned bool) string {
	switch {
	case selfSigned:
		return "not applicable (self-signed)"
	case match == "":
		return "no. The server did not send it, and it is not in the scanning machine's trust store."
	case match == tlsreport.IssuerMatchSignature:
		return "yes, and its signature on this certificate was validated"
	case match == tlsreport.IssuerMatchName:
		return "yes, by name and key identifier; its signature on this certificate was not validated"
	}
	return "yes, " + match
}

// sentIn says in which protocols the server sent a certificate, from the names the
// scan gave its connections (CertificateReport.SeenDuring), which results files keep:
//
//	"standard connection (TLS 1.3)"             TLS 1.3
//	"TLS 1.2 handshake, RSA authentication"     TLS 1.2 (RSA authentication)
//	"DTLS 1.3 handshake read by Hordwise"     DTLS 1.3
//	"QUIC handshake for doq"                    QUIC (doq)
//
// Any other name stays as it is. Each is said once, and "TLS 1.2" not at all beside
// "TLS 1.2 (RSA authentication)".
func sentIn(seenDuring []string) []string {
	sent := []string{}
	for _, name := range seenDuring {
		if version, ok := strings.CutPrefix(name, "standard connection ("); ok {
			name = strings.TrimSuffix(version, ")")
		} else if protocol, rest, ok := strings.Cut(name, " handshake"); ok {
			name = protocol
			if detail := strings.TrimPrefix(strings.TrimPrefix(rest, ", "), " for "); detail != "" && detail != " read by Hordwise" {
				name += " (" + detail + ")"
			}
		}
		if !slices.Contains(sent, name) {
			sent = append(sent, name)
		}
	}
	return slices.DeleteFunc(slices.Clone(sent), func(name string) bool {
		return slices.ContainsFunc(sent, func(other string) bool { return strings.HasPrefix(other, name+" (") })
	})
}

// signatureNote says in one sentence what the signature schemes mean. A
// server can only sign with the key in its own certificate, so a
// post-quantum signature needs a post-quantum (ML-DSA or SLH-DSA)
// certificate. A classical certificate does not matter for harvest now,
// decrypt later (HNDL): only the key exchange does. The TLS 1.3 list is
// used because only TLS 1.3 can offer one.
func signatureNote(tls13 []tlsreport.SchemeReport) string {
	kinds := subject.SignatureKinds(judgement.Trust{}, tls13) // what is there, whether or not it is trusted
	switch {
	case kinds.Any() && kinds.Classical:
		return "A post-quantum certificate was presented. Classical signatures are also accepted."
	case kinds.Any():
		return "A post-quantum certificate was presented."
	}
	return "No post-quantum certificate was presented. This is a future risk: it does not put traffic recorded today at risk."
}

// certificateSchemes stands in for the signature schemes of a scan that lists none (QUIC and VNC): the
// key of the server's own certificate, which it sends first. These scans accept a post-quantum one in
// every connection, so a server that prefers one shows it.
func certificateSchemes(report *tlsreport.Report) []tlsreport.SchemeReport {
	if len(report.SignatureSchemes.TLS13) > 0 {
		return report.SignatureSchemes.TLS13
	}
	key := report.Certificates[0].PublicKey
	return []tlsreport.SchemeReport{{Name: key.Text(), Primitives: certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve)}}
}

// schemeRows makes the rows of a table of signature schemes, with their
// verdicts from v, judged in the given part.
func schemeRows(d subject.Drawing, family string, schemes []tlsreport.SchemeReport, v *judgement.Report, part string) [][]string {
	rows := [][]string{}
	for _, scheme := range schemes {
		rows = append(rows, []string{tlsreport.SchemeLabelIn(family, scheme.Name), scheme.ID, d.VerdictCell(v.Of(part, scheme.Name))})
	}
	return rows
}

// orderNote says whose order a list of groups or curves is in (see
// tlsscan.CipherSuiteListing.Preference), for a list of cipher suites, groups
// or curves.
func orderNote(d subject.Drawing, preference string) {
	switch preference {
	case tlsreport.PreferenceServer:
		d.Note("This server decides the priority, which is listed below.")
	case tlsreport.PreferenceClient:
		d.Note("This server lets the client decide the priority. The list below is in Hordwise's own order, best first.")
	}
}

// SchemeTable writes a table of signature schemes, with their verdicts
// from v, judged in the given part. family is "TLS" or "DTLS".
func SchemeTable(d subject.Drawing, indent int, family string, schemes []tlsreport.SchemeReport, v *judgement.Report, part string) {
	d.NamedTable(indent, []string{"NAME", "ID", d.VerdictColumn()}, schemeRows(d, family, schemes, v, part))
}
