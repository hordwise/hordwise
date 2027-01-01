// Package machinecerts is the subject for the machine's own certificates:
// the ones its services present.
package machinecerts

// The machine's own certificates as a subject (see package subject).
// Reading them is package collectors/machinecerts; this file judges them, draws
// the MACHINE CERTIFICATES section, gives their readiness parts (answers.go) and
// adds the CBOM components. Their answer is its own (AnswerCertificate, shown as
// Certificates), not part of TLS or SSH, and for information only.

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/layout"
)

// Name is the subject's name.
const Name = "machine_certificates"

// Subject is the machine's own certificates.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Showing   = Subject{}
	_ subject.Answering = Subject{}
)

// Name is the subject's name.
func (Subject) Name() string { return Name }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{Starts: []string{"Machine certificate "}}
}

// Present says whether the machine holds any certificates of its own.
func (Subject) Present(report *machinereport.Report) bool { return len(report.Certificates) > 0 }

// ReadinessAnswer describes the answer the parts below make up.
func (Subject) ReadinessAnswer() subject.MachineAnswer {
	return subject.MachineAnswer{Protocol: machinereport.AnswerCertificate, Label: "Certificates", Proof: true}
}

// Judge classifies the key and signature of each of the machine's own
// certificates that has not expired, and of the issuers above it, as the
// network scan does for a server's chain, or as key establishment for one
// whose key opens encrypted data: the certificate itself as an
// end-entity, the others by their role. A self-signed certificate's
// signature is not classified. A root's key is already a finding under its
// trust store, so only the other issuers get findings of their own; every
// link gets a verdict.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.Certificates {
		certificate := &report.Certificates[i]
		// An expired one that protects data still opens what was encrypted for it.
		if certificate.Expired && !certificate.ProtectsData() {
			continue
		}
		where := "certificate " + certinfo.CertificateName(certificate.Subject, certificate.DNSNames, certificate.SHA256Fingerprint) + " (" + certificate.Store + ")"

		key := &certificate.PublicKey
		protocol, use := subject.ProtocolTLS, subject.UseEndEntity
		if certificate.ProtectsData() { // judged as what unlocks a disk is (subject/disk)
			protocol, use = subject.ProtocolMachine, subject.UseKeyEstablishment
		}
		verdict := c.ClassifyAs(protocol, use, key.Text()+" in "+where,
			certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve))
		f.Judge(certreport.PartMachineKey, certificate.SHA256Fingerprint, verdict)
		f.NoteItem("Machine "+where+": key "+key.Text(), verdict)
		if certificate.Expired || certificate.OnlyProtectsData() { // who signed it does not protect the data
			continue
		}

		if !certificate.SelfSigned {
			verdict = c.ClassifyAs(subject.ProtocolTLS, subject.UseEndEntity, certinfo.SignatureText(certificate.SignatureAlgorithm, certificate.IssuerKey)+" on "+where,
				certinfo.CertificateSignaturePrimitives(certificate.SignatureAlgorithm))
			f.Judge(certreport.PartMachineSignature, certificate.SHA256Fingerprint, verdict)
			f.NoteItem("Machine "+where+": signature "+certinfo.SignatureText(certificate.SignatureAlgorithm, certificate.IssuerKey), verdict)
		}

		for j := range certificate.Chain {
			link := &certificate.Chain[j]
			use, role := subject.UseCertificateAuthorityIntermediate, "intermediate CA certificate "
			if link.Root {
				use, role = subject.UseCertificateAuthorityRoot, "root CA certificate "
			}
			role += certinfo.CertificateName(link.Subject, nil, link.SHA256Fingerprint)
			key := &link.PublicKey
			verdict := c.ClassifyAs(subject.ProtocolTLS, use, key.Text()+" in "+role,
				certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve))
			f.Judge(link.KeyPart(), link.SHA256Fingerprint, verdict)
			if !link.Root {
				f.NoteItem("Machine "+where+": "+role+" key "+key.Text(), verdict)
				sig := c.ClassifyAs(subject.ProtocolTLS, use, certinfo.SignatureName(link.SignatureAlgorithm)+" on "+role,
					certinfo.CertificateSignaturePrimitives(link.SignatureAlgorithm))
				f.Judge(certreport.PartChainIntermediateSig, link.SHA256Fingerprint, sig)
				f.NoteItem("Machine "+where+": "+role+" signature "+certinfo.SignatureName(link.SignatureAlgorithm), sig)
			}
		}
	}
}

// AnswerEntries gives each certificate its post-quantum answer
// (subject.Answering).
func (Subject) AnswerEntries(report *machinereport.Report) {
	for i := range report.Certificates {
		c := &report.Certificates[i]
		if c.OnlyProtectsData() {
			continue // it is no proof of identity
		}
		c.PostQuantum, c.Why = postQuantumAnswer(report.Trust, *c)
	}
}

// Readiness gives the certificates' entries in the readiness summary.
// Expired ones are not counted.
func (Subject) Readiness(report *machinereport.Report) []machinereport.PQPart {
	return certificateParts(report.Certificates)
}

// Draw lists the machine's own certificates: each with its key, signature,
// where its private key is, whether it is post-quantum, what uses it and the
// authorities above it.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	d.Heading("MACHINE CERTIFICATES")
	d.Explain("This section lists the certificates that prove this machine's identity to others, such as those of its web, mail or remote desktop services.")
	if slices.ContainsFunc(report.Certificates, certreport.MachineCertificate.ProtectsData) {
		d.Explain("It also lists those whose keys open encrypted data. They are judged as a risk today, because that data can be copied now.")
	}
	for _, c := range report.Certificates {
		title := certinfo.CertificateName(c.Subject, c.DNSNames, c.SHA256Fingerprint)
		if c.FriendlyName != "" {
			title += " (" + c.FriendlyName + ")"
		}
		d.Subheading(title)
		// An expired certificate is not judged, nor are its issuers, though
		// another certificate may share one of them.
		judged := v
		if c.Expired || c.OnlyProtectsData() {
			judged = nil
		}
		d.Table(4, facts(c, v, judged, d))
		drawServices(c.UsedBy, d)
		drawChain(c, judged, d)
	}
}

// facts are the label and value rows of one certificate. judged has the verdicts on what proves
// its identity, and is nil if that is not assessed.
func facts(c certreport.MachineCertificate, v, judged *judgement.Report, d subject.Drawing) [][]string {
	place := "File:"
	if strings.HasPrefix(c.Store, "HK") {
		place = "Store:" // Windows' certificate stores are in its registry
	}
	rows := [][]string{{place, c.Store}}
	if c.Owner != "" && c.Owner != "machine" {
		rows = append(rows, []string{"Belongs to:", c.Owner})
	}
	if c.Container != "" {
		rows = append(rows, []string{"Container:", c.Container})
	}
	valid := formatDate(c.NotBefore) + " to " + formatDate(c.NotAfter)
	switch {
	case c.Expired && c.ProtectsData():
		valid += " (expired, but its key still opens the data)"
	case c.Expired:
		valid += " (expired, which means that it is not assessed)"
	}
	rows = append(rows, []string{"Issuer:", c.Issuer}, []string{"Valid:", valid})
	if len(c.Uses) > 0 {
		rows = append(rows, []string{"Uses:", strings.Join(c.Uses, ", ")})
	}

	signature := certinfo.SignatureName(c.SignatureAlgorithm)
	switch {
	case c.SelfSigned:
		signature += d.NotAssessedSuffix(layout.SelfSignedReason)
	case c.OnlyProtectsData():
		signature += d.NotAssessedSuffix("it does not protect the data")
	default:
		signature += d.VerdictSuffix(judged.Of(certreport.PartMachineSignature, c.SHA256Fingerprint))
	}
	keyVerdict := judged
	if c.ProtectsData() {
		keyVerdict = v
	}
	rows = append(rows,
		[]string{"Public key:", certinfo.KeyText(c.PublicKey.Algorithm, int(c.PublicKey.Bits), c.PublicKey.Curve) + d.VerdictSuffix(keyVerdict.Of(certreport.PartMachineKey, c.SHA256Fingerprint))},
		[]string{"Signed with:", signature})
	if !c.ChainComplete && !c.SelfSigned {
		rows = append(rows, []string{"Chain:", "incomplete, as the next issuer is not in this machine's stores"})
	}
	rows = append(rows, []string{"Private key:", keyText(c)})
	if c.OnlyProtectsData() {
		return rows
	}
	return append(rows,
		[]string{"Post-quantum authentication:", d.AnswerText(c.PostQuantum)},
		[]string{"Reason:", c.Why})
}

// keyText says where a certificate's private key is.
func keyText(c certreport.MachineCertificate) string {
	switch {
	case c.KeyLocation != certreport.KeyInFile || c.KeyProvider == "":
		return c.KeyLocation + providerText(c.KeyProvider)
	case c.KeyProvider == c.Store:
		return "in the same file as the certificate"
	}
	return c.KeyProvider
}

// drawServices lists the services whose settings name a certificate.
func drawServices(services []certreport.Service, d subject.Drawing) {
	if len(services) == 0 {
		return
	}
	rows, notes := [][]string{}, []string{}
	for _, s := range services {
		rows = append(rows, []string{s.Service, stateText(s), s.Config})
		if s.Note != "" && !slices.Contains(notes, s.Note) {
			notes = append(notes, s.Note)
		}
	}
	d.Gap()
	d.Label(4, "Used by")
	d.NamedTable(6, []string{"SERVICE", "STATE", "NAMED IN"}, rows)
	for _, note := range notes {
		d.NoteAt(6, note)
	}
}

// drawChain lists the authorities above a certificate. An intermediate's key and signature
// are judged. Of a root only the key is, as nothing relies on its signature.
func drawChain(c certreport.MachineCertificate, v *judgement.Report, d subject.Drawing) {
	if len(c.Chain) == 0 {
		return
	}
	rows := [][]string{}
	for _, link := range c.Chain {
		kind, signature := "intermediate", v.Of(certreport.PartChainIntermediateSig, link.SHA256Fingerprint)
		if link.Root {
			kind, signature = "root", judgement.Verdict{}
		}
		classification := layout.KeyAndSignatureCell(v.Of(link.KeyPart(), link.SHA256Fingerprint), signature, d)
		if classification == "" {
			classification = d.NotAssessed("")
		}
		rows = append(rows, []string{certinfo.CertificateName(link.Subject, nil, link.SHA256Fingerprint), kind,
			certinfo.KeyText(link.PublicKey.Algorithm, int(link.PublicKey.Bits), link.PublicKey.Curve), certinfo.SignatureName(link.SignatureAlgorithm), classification})
	}
	d.Gap()
	d.Label(4, "Certificate authorities above it")
	d.NamedTable(6, []string{"NAME", "TYPE", "KEY", "SIGNED WITH", d.VerdictColumn()}, rows)
}

// formatDate shows a date the way every report does.
func formatDate(t time.Time) string { return t.UTC().Format("2006-01-02") }

// stateText says whether a service was running: "listening on 443, 80", "running", "not
// running", or that it is not known.
func stateText(s certreport.Service) string {
	switch s.Use {
	case machinereport.UseListening:
		ports := []string{}
		for _, port := range s.Ports {
			ports = append(ports, strconv.Itoa(port))
		}
		return "listening on " + strings.Join(ports, ", ")
	case machinereport.UseRunning:
		return "running"
	case machinereport.UseNotSeen:
		return "not running"
	}
	return "not known"
}

// providerText is " (provider)", or nothing.
func providerText(provider string) string {
	if provider == "" {
		return ""
	}
	return " (" + provider + ")"
}

// AddToCBOM adds the machine's own certificates, each with the issuers
// above it that were found, as certificate components (the same kind a
// server's chain gives, so the environment CBOM shares a certificate
// between the machine that holds it and the server that sends it). A host
// property for each says where it is, where its private key is, which
// service uses it and whether that service was running.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	for _, c := range report.Certificates {
		issuer := ""
		if len(c.Chain) > 0 {
			issuer = c.Chain[0].SHA256Fingerprint
		}
		ref := b.AddCertificate(subject.CertificateComponent{
			Name:               certinfo.CertificateName(c.Subject, c.DNSNames, c.SHA256Fingerprint),
			Subject:            c.Subject,
			Issuer:             c.Issuer,
			NotBefore:          c.NotBefore,
			NotAfter:           c.NotAfter,
			SerialNumber:       c.SerialNumber,
			DNSNames:           c.DNSNames,
			SubjectKeyID:       c.SubjectKeyID,
			AuthorityKeyID:     c.AuthorityKeyID,
			Details:            &c.Details,
			Key:                c.PublicKey,
			SignatureAlgorithm: c.SignatureAlgorithm,
			IssuerKey:          c.IssuerKey,
			Fingerprint:        c.SHA256Fingerprint,
			IssuerFingerprint:  issuer,
			Locations:          []subject.Location{{Path: c.Store, Context: c.Container}},
			IssuerMatch:        "found in this machine's certificate stores",
		})
		addPrivateKey(c, ref, b)
		// The issuers above it, each pointing at the next.
		for i, link := range c.Chain {
			next := ""
			if i+1 < len(c.Chain) {
				next = c.Chain[i+1].SHA256Fingerprint
			}
			key := link.PublicKey
			b.AddCertificate(subject.CertificateComponent{
				Name:               certinfo.CertificateName(link.Subject, nil, link.SHA256Fingerprint),
				Subject:            link.Subject,
				Issuer:             link.Issuer,
				NotBefore:          link.NotBefore,
				NotAfter:           link.NotAfter,
				SerialNumber:       link.SerialNumber,
				SubjectKeyID:       link.SubjectKeyID,
				AuthorityKeyID:     link.AuthorityKeyID,
				Details:            &link.Details,
				Key:                key,
				SignatureAlgorithm: link.SignatureAlgorithm,
				IssuerKey:          issuerKeyAbove(c.Chain, i, &key, link.Root),
				Fingerprint:        link.SHA256Fingerprint,
				IssuerFingerprint:  next,
				IssuerMatch:        "found in this machine's certificate stores",
			})
		}

		text := ref + " in " + c.Store + " (" + c.Owner + inContainer(c) + "); private key: " + c.KeyLocation + providerSuffix(c.KeyProvider)
		for _, service := range c.UsedBy {
			text += "; used by " + service.Service + " (named in " + service.Config + ")"
			switch service.Use {
			case machinereport.UseListening, machinereport.UseRunning:
				text += ", running"
			case machinereport.UseNotSeen:
				text += ", not running"
			}
		}
		if c.Expired {
			text += "; expired"
		}
		b.AddMachineProperty(subject.Property{Name: "hordwise:machine-certificate", Value: text})
	}
}

// addPrivateKey adds the private key of a machine certificate, if the scan knows
// where it is, and links it to the certificate. The certificate's public key
// describes it, as the secret is never read. A key that Windows holds has no path,
// and says where it is held instead. certificateRef is the certificate's reference.
func addPrivateKey(c certreport.MachineCertificate, certificateRef string, b subject.CBOM) {
	key := subject.KeyComponent{
		Algorithm: c.PublicKey.Algorithm, Bits: int(c.PublicKey.Bits), Curve: c.PublicKey.Curve,
		Private: true, PublicHalf: []string{certificateRef},
	}
	switch {
	case c.KeyLocation == certreport.KeyInFile && c.KeyProvider != "":
		key.Ref, key.Name = subject.PrivateKeyRef(c.KeyProvider, c.Container), c.KeyProvider
		key.Locations = []subject.Location{{Path: c.KeyProvider, Context: c.Container}}
	case certreport.KeyHeldByWindows(c.KeyLocation):
		// The same certificate can be in several stores. Its key is one, unless
		// the stores say that it is held in different places.
		key.Ref = subject.PrivateKeyPrefix + c.SHA256Fingerprint + "@" + c.KeyLocation
		key.Name = "private key of certificate " + certinfo.CertificateName(c.Subject, c.DNSNames, c.SHA256Fingerprint)
		key.Properties = []subject.Property{
			{Name: "hordwise:private-key-held-in", Value: c.KeyLocation},
			{Name: "hordwise:private-key-provider", Value: c.KeyProvider},
		}
	default:
		return // not found, or not looked for
	}
	b.AddPublicKey(key)
}

// issuerKeyAbove is the key that signed link i of a chain: the next link's,
// a root's own, or none if the chain stops there.
func issuerKeyAbove(chain []certreport.Link, i int, own *certinfo.PublicKeyReport, root bool) *certinfo.PublicKeyReport {
	if root {
		return own
	}
	if i+1 >= len(chain) {
		return nil
	}
	key := chain[i+1].PublicKey
	return &key
}

// providerSuffix is ", provider" or nothing.
func providerSuffix(provider string) string {
	if provider == "" {
		return ""
	}
	return ", " + provider
}

// inContainer is ", in <container>" for a certificate in a running container.
func inContainer(c certreport.MachineCertificate) string {
	if c.Container == "" {
		return ""
	}
	return ", in " + c.Container
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionCertificates }
