// Package certfiles is the subject for the certificate and private key
// files found on disk, and the machine's other Windows certificate stores.
package certfiles

// The certificate and key files as a subject (see package subject).
// Reading them is package collectors/certfiles; this file judges what was read,
// draws the three sections (CERTIFICATE FILES, WINDOWS CERTIFICATE STORES,
// PRIVATE KEY FILES) and adds the CBOM components.

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/layout"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// Name is the subject's name.
const Name = "certificate_files"

// Subject is the certificate and key files found on disk, and the machine's
// other Windows certificate stores. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Placed  = Subject{}
	_ subject.Showing = Subject{}
)

// Place says the sections are drawn after the machine's own certificates,
// where they always were (see subject.Placed).
func (Subject) Place() subject.Place { return subject.PlaceAfterConfigs }

func (Subject) Name() string { return Name }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{
		Starts:   []string{"Certificate file ", "Certificate in Windows store ", "Private key file "},
		Contains: []string{" root CA certificates in "}, // the ones that count them (noteQuantumRoots)
	}
}

// ReadinessAnswer is empty: the inventory gives no readiness answer.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

// Readiness gives no parts: none of this changes the machine's answers.
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// Present says whether there is anything to show.
func (Subject) Present(report *machinereport.Report) bool {
	return len(report.CertificateFiles) > 0 || len(report.FilesLeftOut) > 0 || len(report.KeyFiles) > 0 ||
		len(report.StoreCertificates) > 0 || len(report.StoreCertificatesLeftOut) > 0
}

// Judge classifies the certificates and private keys found in files. A
// certificate's key is judged by its role (a self-signed CA is a root,
// another CA an intermediate, the rest end-entities), and its signature too
// unless it is self-signed. Expired certificates are listed and not judged,
// as the machine's are.
//
// Root CA certificates that fail only because their key is
// quantum-vulnerable (judgement.RootKeyReason) are counted in one finding for
// the files, and another for the Windows stores, rather than one finding
// each: only their CAs can replace them, and a machine can hold many. The
// tables still list every one. A single such certificate is named.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, list := range []struct {
		certificates []certreport.CertificateFile
		where        string
	}{{report.CertificateFiles, "in files"}, {report.StoreCertificates, "in Windows certificate stores"}} {
		var roots []quantumRoot
		for i := range list.certificates {
			if root, ok := judgeCertificateFile(&list.certificates[i], c, f); ok {
				roots = append(roots, root)
			}
		}
		noteQuantumRoots(roots, list.where, f)
	}
	for i := range report.KeyFiles {
		judgeKeyFile(&report.KeyFiles[i], c, f)
	}
}

// quantumRoot is a root CA certificate whose finding is held back, so that
// there can be one for several (see Judge).
type quantumRoot struct {
	item, problem, fingerprint string
	verdict                    judgement.Verdict
}

// noteQuantumRoots makes the findings for the roots judgeCertificateFile held
// back: one that counts them (by fingerprint, as one certificate can be in
// several files), or the root's own if there is only one.
func noteQuantumRoots(roots []quantumRoot, where string, f subject.HostFindings) {
	distinct := map[string]bool{}
	for _, root := range roots {
		distinct[root.fingerprint] = true
	}
	switch {
	case len(distinct) > 1:
		f.NoteItem(fmt.Sprintf("%d root CA certificates %s", len(distinct), where),
			judgement.Because(judgement.NonCompliant, judgement.RootKeyReason))
	case len(roots) > 0:
		for _, root := range roots {
			f.NoteAbout(root.item, root.problem, root.verdict)
		}
	}
}

// judgeCertificateFile classifies one certificate found in a file or a
// Windows store. If it is a root CA certificate that fails only for its
// quantum-vulnerable key, it does not note the finding but returns it, with
// true, for the caller to count.
func judgeCertificateFile(c *certreport.CertificateFile, classify subject.Classifier, f subject.HostFindings) (quantumRoot, bool) {
	protectsData := c.ProtectsData()
	// An expired one that protects data still opens what was encrypted for it.
	if c.PublicKey == nil || c.Expired && !protectsData {
		return quantumRoot{}, false
	}
	use, role := subject.UseEndEntity, "certificate "
	switch {
	case c.CA && c.SelfSigned:
		use, role = subject.UseCertificateAuthorityRoot, "root CA certificate "
	case c.CA:
		use, role = subject.UseCertificateAuthorityIntermediate, "intermediate CA certificate "
	}
	item := certreport.CertificateFileItem(*c)
	key := c.PublicKey
	if protectsData { // judged as what unlocks a disk is (subject/disk), whoever signed it
		verdict := classify.ClassifyAs(subject.ProtocolMachine, subject.UseKeyEstablishment, key.Text()+" in "+role+c.Subject,
			certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve))
		f.Judge(certreport.PartCertificateFileKey, certreport.CertificateFileKeyItem(*c), verdict)
		f.NoteAbout(item, "key "+key.Text(), verdict)
		return quantumRoot{}, false
	}
	verdict := classify.ClassifyAs(subject.ProtocolTLS, use, key.Text()+" in "+role+c.Subject,
		certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve))
	f.Judge(certreport.PartCertificateFileKey, certreport.CertificateFileKeyItem(*c), verdict)
	if use == subject.UseCertificateAuthorityRoot && verdict.FailsOnlyFor(judgement.RootKeyReason) {
		return quantumRoot{item, "key " + key.Text(), c.SHA256Fingerprint, verdict}, true
	}
	f.NoteAbout(item, "key "+key.Text(), verdict)
	if !c.SelfSigned {
		verdict = classify.ClassifyAs(subject.ProtocolTLS, use, certinfo.SignatureName(c.SignatureAlgorithm)+" on "+role+c.Subject,
			certinfo.CertificateSignaturePrimitives(c.SignatureAlgorithm))
		f.Judge(certreport.PartCertificateFileSig, c.SHA256Fingerprint, verdict)
		f.NoteAbout(item, "signature "+certinfo.SignatureName(c.SignatureAlgorithm), verdict)
	}
	return quantumRoot{}, false
}

// judgeKeyFile classifies one private key file.
func judgeKeyFile(k *certreport.KeyFile, classify subject.Classifier, f subject.HostFindings) {
	if k.Algorithm == "" || strings.HasPrefix(k.Algorithm, "not known") {
		return // encrypted PKCS #8: the kind of key is not known
	}
	protocol := subject.ProtocolTLS
	if k.SSHType != "" {
		protocol = subject.ProtocolSSH
	}
	text := certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
	verdict := classify.ClassifyAs(protocol, subject.UseEndEntity, text+" in key file "+k.Path,
		certinfo.KeyPrimitives(k.Algorithm, int(k.Bits), k.Curve))
	f.Judge(certreport.PartKeyFile, certreport.KeyFileItem(k.Path, text), verdict)
	f.NoteAbout(certreport.KeyFileName(*k), "key "+text, verdict)
}

// Draw writes the sections that have something to show, one compact row
// for each certificate or key, then what was left out.
func (Subject) Draw(report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	drawCertificateFiles(report, v, d)
	drawStoreCertificates(report, v, d)
	drawKeyFiles(report.KeyFiles, v, d)
}

// drawCertificateFiles lists the certificates found in files.
func drawCertificateFiles(report *machinereport.Report, v *judgement.Report, d subject.Drawing) {
	if len(report.CertificateFiles) == 0 && len(report.FilesLeftOut) == 0 {
		return
	}
	d.Heading("CERTIFICATE FILES")
	d.Explain("This section lists the certificates that the disk search found in files, other than the machine's own. " +
		"They may not be in use, which is why they do not change the Authentication answer.")
	left := [][]string{}
	for _, l := range report.FilesLeftOut {
		left = append(left, []string{strconv.Itoa(l.Files), l.Reason})
	}
	drawLeftOut("Files left out", "FILES", left, d)

	read := [][]string{append([]string{"PATH", "BELONGS TO"}, certificateColumns(d)...)}
	unread := [][]string{{"PATH", "BELONGS TO", "IDENTICAL COPIES", "PRIVATE KEY", "REASON", d.VerdictColumn()}}
	for _, c := range report.CertificateFiles {
		if c.NotRead != "" {
			unread = append(unread, []string{c.Path, c.Owner, copiesCell(c.Copies), c.PrivateKey, wording.UpperFirst(c.NotRead), d.NotAssessed("could not be read")})
			continue
		}
		read = append(read, append([]string{c.Path, c.Owner}, certificateCells(c, v, d)...))
	}
	drawCertificates("Certificates in files", read, unread, d)
}

// copiesCell counts the files with the same contents. The JSON report names them.
func copiesCell(copies []string) string {
	if len(copies) == 0 {
		return ""
	}
	return strconv.Itoa(len(copies))
}

// drawStoreCertificates lists the certificates in the machine's other
// Windows certificate stores.
func drawStoreCertificates(report *machinereport.Report, v *judgement.Report, d subject.Drawing) {
	if len(report.StoreCertificates) == 0 && len(report.StoreCertificatesLeftOut) == 0 {
		return
	}
	d.Heading("WINDOWS CERTIFICATE STORES")
	d.Explain("This section lists the certificates in the machine's other certificate stores. They may not be in use, " +
		"which is why they do not change the Authentication answer. From the stores of each user, Hordwise lists only the keys that open encrypted files and messages, under ENCRYPTION KEYS OF USERS.")

	left := [][]string{}
	for _, l := range report.StoreCertificatesLeftOut {
		left = append(left, []string{strconv.Itoa(l.Certificates), l.Reason})
	}
	drawLeftOut("Certificates left out", "CERTIFICATES", left, d)

	read := [][]string{append([]string{"STORE", "FROM", "FRIENDLY NAME"}, certificateColumns(d)...)}
	unread := [][]string{{"STORE", "FROM", "THUMBPRINT", "REASON", d.VerdictColumn()}}
	for _, c := range report.StoreCertificates {
		if c.NotRead != "" {
			unread = append(unread, []string{c.Store, c.From, c.Thumbprint, wording.UpperFirst(c.NotRead), d.NotAssessed("could not be read")})
			continue
		}
		friendly := c.FriendlyName
		if friendly == commonNameOf(c.Subject) {
			friendly = "" // it would only repeat the subject
		}
		read = append(read, append([]string{c.Store, c.From, friendly}, certificateCells(c, v, d)...))
	}
	drawCertificates("Certificates in these stores", read, unread, d)
}

// drawLeftOut counts what a section leaves out, by reason. It stands above the
// section's list, to be read before it.
func drawLeftOut(title, counted string, rows [][]string, d subject.Drawing) {
	if len(rows) == 0 {
		return
	}
	d.Subheading(title)
	d.NamedTable(4, []string{counted, "REASON"}, rows)
}

// drawCertificates draws a section's certificates, then those that could not be read. The
// first row of each table is its headings.
func drawCertificates(title string, read, unread [][]string, d subject.Drawing) {
	if len(read) > 1 || len(unread) == 1 {
		d.Subheading(title)
		if len(read) == 1 {
			d.NoteAt(4, "None were found.")
		} else {
			d.HeadedTable(4, layout.WithoutEmptyColumns(read))
		}
	}
	if len(unread) > 1 {
		d.Subheading("Certificates that could not be read")
		d.HeadedTable(4, layout.WithoutEmptyColumns(unread))
	}
}

// certificateColumns names the cells that certificateCells gives.
func certificateColumns(d subject.Drawing) []string {
	return []string{"SUBJECT", "TYPE", "KEY", "SIGNED WITH", "VALID TO", "PRIVATE KEY", d.VerdictColumn()}
}

// certificateCells are the cells of a certificate that was read, in a file or a store.
func certificateCells(c certreport.CertificateFile, v *judgement.Report, d subject.Drawing) []string {
	kind := "not an authority"
	switch {
	case c.CA && c.SelfSigned:
		kind = "root"
	case c.CA:
		kind = "intermediate"
	}
	key := ""
	if c.PublicKey != nil {
		key = certinfo.KeyText(c.PublicKey.Algorithm, int(c.PublicKey.Bits), c.PublicKey.Curve)
	}
	signature := certinfo.SignatureName(c.SignatureAlgorithm)
	if c.SelfSigned {
		signature += " (self-signed)" // not judged: see layout.SelfSignedReason
	}
	validTo := formatDate(c.NotAfter)
	if c.Expired {
		validTo += " (expired)"
	}
	return []string{commonNameOf(c.Subject), kind, key, signature, validTo, c.PrivateKey, verdictCell(c, v, d)}
}

// verdictCell is a certificate's COMPLIANCE cell: its key's and its
// signature's verdicts, as one when they agree.
func verdictCell(c certreport.CertificateFile, v *judgement.Report, d subject.Drawing) string {
	protectsData := c.ProtectsData()
	if c.Expired && !protectsData {
		return d.NotAssessed("expired")
	}
	if c.PublicKey == nil {
		return ""
	}
	key := v.Of(certreport.PartCertificateFileKey, certreport.CertificateFileKeyItem(c))
	if protectsData { // its signature is not what protects the data, and is not judged
		return d.VerdictCell(key)
	}
	signature := v.Of(certreport.PartCertificateFileSig, c.SHA256Fingerprint)
	if c.SelfSigned {
		signature = judgement.Verdict{}
	}
	return layout.KeyAndSignatureCell(key, signature, d)
}

// drawKeyFiles lists the private key files found.
func drawKeyFiles(keys []certreport.KeyFile, v *judgement.Report, d subject.Drawing) {
	if len(keys) == 0 {
		return
	}
	d.Heading("PRIVATE KEY FILES")
	d.Explain("This section lists the private keys that the disk search found in files. Hordwise reads only enough to tell " +
		"the kind of key, and never shows or saves the secret part. A key that is next to its certificate is listed with it, " +
		"under CERTIFICATE FILES. OpenSSH's host keys are under SSH.")
	rows := [][]string{{"PATH", "BELONGS TO", "KEY", "FORMAT", "READ FROM", "PASSWORD-PROTECTED", d.VerdictColumn()}}
	for _, k := range keys {
		key, verdict := keyFileCells(k, v, d)
		from := ""
		if k.DescribedFrom != "" {
			from = softwarereport.FileName(k.DescribedFrom) // the key file was not opened
		}
		password := k.Encrypted.YesNo()
		if k.Encrypted == scalar.Unknown {
			password = "not known"
		}
		rows = append(rows, []string{k.Path, k.Owner, key, k.Format, from, password, verdict})
	}
	d.HeadedTable(2, layout.WithoutEmptyColumns(rows))
}

// keyFileCells are the KEY and POLICY COMPLIANCE cells of a private key file. The kind of
// some encrypted keys cannot be told, and is then not judged (judgeKeyFile).
func keyFileCells(k certreport.KeyFile, v *judgement.Report, d subject.Drawing) (key, verdict string) {
	switch {
	case k.Algorithm == "" && k.Encrypted == scalar.Yes:
		return "not known (encrypted)", d.NotAssessed("the kind of key is not known without its password")
	case k.Algorithm == "":
		return "not known", d.NotAssessed("the kind of key is not known")
	}
	key = certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
	if strings.HasPrefix(k.Algorithm, "not known") {
		return key, d.NotAssessed("the kind of key is not known")
	}
	return key, d.ExtraReasonsCell(v.Of(certreport.PartKeyFile, certreport.KeyFileItem(k.Path, key)))
}

// formatDate shows a date the way every report does.
func formatDate(t time.Time) string { return t.UTC().Format("2006-01-02") }

// commonNameOf is a distinguished name's common name if it has one, or the
// whole name.
func commonNameOf(name string) string {
	for _, part := range strings.Split(name, ",") {
		if value, ok := strings.CutPrefix(part, "CN="); ok {
			return value
		}
	}
	if name == "" {
		return "(no subject)"
	}
	return name
}

// AddToCBOM adds the certificates found in files or in the machine's other
// Windows stores, each saying on the machine where it is
// (hordwise:certificate-file, or hordwise:store-certificate); their
// issuers are not looked for, as they are an inventory. Then the private key
// files, from their public part (the secret is never read): the kind of
// key, its size, and for SSH keys the public key's fingerprint.
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	addCertificateFiles(report.CertificateFiles, b)
	addCertificateFiles(report.StoreCertificates, b)
	for _, k := range report.KeyFiles {
		text := k.Path + " (" + k.Owner + ", " + k.Format
		if k.Encrypted != scalar.Unknown {
			text += ", password: " + k.Encrypted.YesNo()
		}
		text += ")"
		if k.Algorithm != "" && !strings.HasPrefix(k.Algorithm, "not known") {
			ref := b.AddPublicKey(subject.KeyComponent{
				Ref: subject.PrivateKeyRef(k.Path, ""), Name: k.Path, ID: k.SHA256Fingerprint,
				Algorithm: k.Algorithm, Bits: int(k.Bits), Curve: k.Curve, Private: true,
				Locations: subject.LocationsOf(k.Path),
			})
			text = ref + " in " + text
		} else {
			text += ": the kind of key is not known"
			if k.Encrypted == scalar.Yes {
				text += " without the password"
			}
		}
		b.AddMachineProperty(subject.Property{Name: "hordwise:key-file", Value: text})
	}
}

var _ subject.Referring = Subject{}

// MachineRefs says that a machine depends on its private keys, which are its
// own: the same path on another machine holds another key (subject.Referring).
// That goes for the private keys that other subjects add too (machinecerts and
// openssh), as the references of all of them start the same.
func (Subject) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: subject.PrivateKeyPrefix, PerMachine: true}}
}

// addCertificateFiles adds certificates found in files or Windows stores.
func addCertificateFiles(files []certreport.CertificateFile, b subject.CBOM) {
	for _, c := range files {
		text := ""
		if c.NotRead != "" {
			text = c.Path + " (" + c.Owner + ", " + c.Format + "): not read: " + c.NotRead
		} else {
			key := certinfo.PublicKeyReport{}
			if c.PublicKey != nil {
				key = *c.PublicKey
			}
			ref := b.AddCertificate(subject.CertificateComponent{
				Name:               certinfo.CertificateName(c.Subject, nil, c.SHA256Fingerprint),
				Subject:            c.Subject,
				Issuer:             c.Issuer,
				NotBefore:          c.NotBefore,
				NotAfter:           c.NotAfter,
				SerialNumber:       c.SerialNumber,
				Key:                key,
				SignatureAlgorithm: c.SignatureAlgorithm,
				Fingerprint:        c.SHA256Fingerprint,
				Locations:          []subject.Location{{Path: c.Path, Context: storeContext(c)}},
			})
			text = ref + " in " + c.Path + " (" + c.Owner + ", " + c.Format + ")"
			if c.Store != "" {
				text = ref + " in Windows store " + c.Store + " (" + c.Path + ")"
				if c.From != "" {
					text += "; from " + c.From
				}
			}
			if c.Expired {
				text += "; expired"
			}
		}
		if c.PrivateKey != "" {
			text += "; private key: " + c.PrivateKey
		}
		name := "hordwise:certificate-file"
		if c.Store != "" {
			name = "hordwise:store-certificate"
		}
		b.AddMachineProperty(subject.Property{Name: name, Value: text})
	}
}

// storeContext names the Windows store a certificate is in, whose path is only
// a registry key; "" for a certificate in a file.
func storeContext(c certreport.CertificateFile) string {
	if c.Store == "" {
		return ""
	}
	return "Windows store " + c.Store
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionCertificates }
