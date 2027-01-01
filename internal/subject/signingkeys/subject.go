// Package signingkeys is the software-signing keys subject (see package
// subject): the keys the machine trusts to sign the software it installs or
// starts. They are the package managers' keys (apt, rpm, FreeBSD's pkg), those
// that container images are signed with (Podman's),
// Secure Boot's (the firmware's PK, KEK, db and Machine Owner Keys) and the
// Linux kernel's (the keys that sign modules). Whoever holds one can have
// software of their choosing installed or started, and they last for years,
// so they are graded with the policy's "software-signing" rules; only their
// publishers can replace them with post-quantum keys.
//
// Reading them is package collectors/signingkeys. This package judges them, draws
// the sections and adds the CBOM components.
package signingkeys

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/signingreport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/layout"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// Name is the subject's name.
const Name = "signing_keys"

// The policy's names for the rules these keys are judged by (a test checks
// they still match the policy's constants).
const (
	useSoftwareSigning = subject.UseSoftwareSigning
)

// Subject is the software-signing keys as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Placed  = Subject{}
	_ subject.Showing = Subject{}
)

// Late says the sections come just before the Java installations (see
// subject.Placed).
func (Subject) Place() subject.Place { return subject.PlaceLate }

func (Subject) Name() string { return Name }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{
		Starts:   []string{"Package signing key (", "Image signing key (", "Secure Boot ", "Kernel key in ", "Kernel module signatures"},
		Contains: []string{" package-signing keys (", " image-signing keys"}, // those that count them (noteHeldKeys)
	}
}

// ReadinessAnswer is empty: the keys give no readiness answer of their own.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *machinereport.Report) bool {
	return len(report.SigningKeys) > 0 || len(report.UnsignedRepositories) > 0 ||
		report.ImageSigning != nil || report.SecureBoot != nil || report.KernelKeys != nil
}

// Readiness gives no parts.
func (Subject) Readiness(*machinereport.Report) []machinereport.PQPart { return nil }

// Judge classifies the package-signing keys, Secure Boot's and the kernel's
// as "software-signing" keys.
//
// Package-signing keys that fail only because they are quantum-vulnerable
// (judgement.PublisherKeyReason) are counted in one finding for each package
// manager, rather than one finding each: only the publisher can replace
// them, and a machine can trust dozens. The table still lists every key. A
// manager with a single such key has it named.
func (Subject) Judge(report *machinereport.Report, c subject.Classifier, f subject.HostFindings) {
	held := map[string][]heldKey{} // by package manager
	managers := []string{}
	for i := range report.SigningKeys {
		if key, ok := judgeSigningKey(&report.SigningKeys[i], c, f); ok {
			if _, seen := held[key.manager]; !seen {
				managers = append(managers, key.manager)
			}
			held[key.manager] = append(held[key.manager], key)
		}
	}
	for _, manager := range managers {
		noteHeldKeys("package-signing keys ("+manager+")", held[manager], f)
	}
	judgeImageKeys(report.ImageSigning, c, f)
	if report.SecureBoot != nil {
		for i := range report.SecureBoot.Keys {
			judgeSecureBootKey(&report.SecureBoot.Keys[i], c, f)
		}
	}
	if report.KernelKeys != nil {
		judgeKernelKeys(report.KernelKeys, c, f)
	}
}

// judgeKernelKeys classifies the kernel's trusted keys as "software-signing"
// keys, and the hash its modules are signed with. An RSA key whose size is
// not known (the kernel does not show it) is judged as RSA only.
func judgeKernelKeys(k *signingreport.KernelKeys, c subject.Classifier, f subject.HostFindings) {
	if k.Hash != "" {
		verdict := c.Classify(subject.ProtocolTLS, k.Hash, []string{k.Hash})
		f.Judge(signingreport.PartKernelHash, k.Hash, verdict)
		f.NoteAbout("Kernel module signatures", "hash "+k.Hash, verdict)
	}
	for i := range k.Keys {
		key := &k.Keys[i]
		primitives := certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve)
		if key.Algorithm == "RSA" && key.Bits == 0 {
			primitives = []string{"RSA"}
		}
		text := certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve)
		verdict := c.ClassifyAs(subject.ProtocolTLS, useSoftwareSigning, text+" in "+kernelKeyItem(*key), primitives)
		f.Judge(signingreport.PartKernelKey, signingreport.KernelKeyItem(key.Keyring, key.Name, text), verdict)
		f.NoteAbout(kernelKeyItem(*key), "key "+text, verdict)
	}
}

// kernelKeyItem names a kernel key in the findings ("Kernel key in
// .builtin_trusted_keys (AlmaLinux kernel signing key)").
func kernelKeyItem(k signingreport.KernelKey) string {
	return "Kernel key in " + k.Keyring + " (" + k.Name + ")"
}

// judgeSigningKey classifies a package-signing key as a "software-signing"
// key. Expired and revoked keys sign nothing the machine accepts and are not
// classified.
//
// A key that fails only for being quantum-vulnerable does not get its finding
// noted: it is returned, with true, for Judge to count.
func judgeSigningKey(k *signingreport.Key, c subject.Classifier, f subject.HostFindings) (heldKey, bool) {
	if k.Algorithm == "" || k.Expired || k.Revoked {
		return heldKey{}, false
	}
	text := certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
	verdict := c.ClassifyAs(subject.ProtocolTLS, useSoftwareSigning, text+" "+signingKeyItem(*k),
		certinfo.KeyPrimitives(k.Algorithm, int(k.Bits), k.Curve))
	f.Judge(signingreport.PartSigningKey, signingreport.KeyItem(*k, text), verdict)
	if verdict.FailsOnlyFor(judgement.PublisherKeyReason) {
		return heldKey{k.Manager, k.Fingerprint, signingKeyItem(*k), "key " + text, verdict}, true
	}
	f.NoteAbout(signingKeyItem(*k), "key "+text, verdict)
	return heldKey{}, false
}

// heldKey is a package-signing key whose finding is held back, so that there
// can be one for several (see Judge).
type heldKey struct {
	manager, fingerprint, item, problem string
	verdict                             judgement.Verdict
}

// noteHeldKeys makes the finding for held keys of one kind, such as a package
// manager's ("package-signing keys (apt)"): one that counts them (by
// fingerprint, as a key can be in several keyrings), or the key's own if there
// is only one.
func noteHeldKeys(kind string, keys []heldKey, f subject.HostFindings) {
	distinct := map[string]bool{}
	for _, key := range keys {
		distinct[key.fingerprint+key.item] = true
	}
	if len(distinct) > 1 {
		f.NoteItem(fmt.Sprintf("%d %s", len(distinct), kind),
			judgement.Because(judgement.NonCompliant, judgement.PublisherKeyReason))
		return
	}
	for _, key := range keys {
		f.NoteAbout(key.item, key.problem, key.verdict)
	}
}

// judgeSecureBootKey classifies a Secure Boot key, past its end date or not:
// firmware does not check dates. Only the key is classified: the certificate
// is trusted because it is in the variable, not because of its signature, as
// for a root.
func judgeSecureBootKey(k *signingreport.SecureBootKey, c subject.Classifier, f subject.HostFindings) {
	if k.PublicKey == nil {
		return
	}
	text := k.PublicKey.Text()
	verdict := c.ClassifyAs(subject.ProtocolTLS, useSoftwareSigning, text+" in "+secureBootKeyItem(*k),
		certinfo.KeyPrimitives(k.PublicKey.Algorithm, int(k.PublicKey.Bits), k.PublicKey.Curve))
	f.Judge(signingreport.PartSecureBootKey, signingreport.SecureBootItem(k.Variable, k.SHA256Fingerprint), verdict)
	f.NoteAbout(secureBootKeyItem(*k), "key "+text, verdict)
}

// signingKeyItem names a package-signing key in the findings ("Package
// signing key (apt) 6ED0E7B82643E131 (Debian Archive Automatic Signing
// Key...)").
func signingKeyItem(k signingreport.Key) string {
	id := shortFingerprint(k.Fingerprint) // as the table gives it
	if id == "" && len(k.TrustedBy) > 0 {
		id = k.TrustedBy[0].File
	}
	item := "Package signing key (" + k.Manager + ") " + id
	if k.Name != "" {
		item += " (" + k.Name + ")"
	}
	return item
}

// secureBootKeyItem names a Secure Boot key in the findings ("Secure Boot db
// key (Microsoft Windows Production PCA 2011)").
func secureBootKeyItem(k signingreport.SecureBootKey) string {
	name := certinfo.ShortName(k.Subject)
	if name == "" {
		name = k.Kind + " key " + k.SHA256Fingerprint[:min(16, len(k.SHA256Fingerprint))]
	}
	return "Secure Boot " + k.Variable + " key (" + name + ")"
}

// Draw writes the sections: the package-signing and image-signing keys, Secure Boot and
// the kernel's module signing.
func (s Subject) Draw(report *machinereport.Report, v *judgement.Report, r *machinereport.PQReadiness, d subject.Drawing) {
	for _, section := range s.Sections() {
		s.DrawIn(section, report, v, r, d)
	}
}

// Sections says that the package-signing keys are drawn with the other keys
// and certificates, and secure boot and kernel module signing with the disk.
func (Subject) Sections() []subject.Section {
	return []subject.Section{subject.SectionCertificates, subject.SectionDiskBoot}
}

// DrawIn draws the part of the subject that belongs in a section.
func (Subject) DrawIn(section subject.Section, report *machinereport.Report, v *judgement.Report, _ *machinereport.PQReadiness, d subject.Drawing) {
	if section == subject.SectionCertificates {
		drawSigningKeys(report, v, d)
		drawImageKeys(report.ImageSigning, v, d)
		return
	}
	drawSecureBoot(report.SecureBoot, v, d)
	drawKernelKeys(report.KernelKeys, v, d)
}

// drawSigningKeys lists the package-signing keys.
func drawSigningKeys(report *machinereport.Report, v *judgement.Report, d subject.Drawing) {
	if len(report.SigningKeys) == 0 && len(report.UnsignedRepositories) == 0 {
		return
	}
	d.Heading("PACKAGE-SIGNING KEYS")
	d.Explain("This section lists the keys that the package manager trusts to sign packages. A future quantum computer could " +
		"forge the signature of a classical key, and have this machine install altered software. Only the publisher, such as " +
		"the distribution, can replace a key with a post-quantum one. Expired and revoked keys are listed, but not assessed.")
	rows := [][]string{{"MANAGER", "KEY", "NAME", "KEY ID", "EXPIRES", "FOUND IN", "REPOSITORIES", d.VerdictColumn()}}
	for _, k := range report.SigningKeys {
		rows = append(rows, signingKeyCells(k, v, d))
	}
	if len(rows) == 1 {
		d.Note("None were found.")
	} else {
		d.HeadedTable(2, layout.WithoutEmptyColumns(rows))
	}

	if len(report.UnsignedRepositories) > 0 {
		d.Subheading("Repositories that accept unsigned packages")
		d.NoteAt(4, "Anyone who can change these repositories, or the connection to them, could have this machine install altered "+
			"software. This risk should be assessed.")
		repositories := [][]string{}
		for _, repository := range report.UnsignedRepositories {
			repositories = append(repositories, []string{repository})
		}
		d.NamedTable(4, []string{"REPOSITORY"}, repositories)
	}
}

// signingKeyCells is the row of a package-signing key.
func signingKeyCells(k signingreport.Key, v *judgement.Report, d subject.Drawing) []string {
	name := k.Name
	if k.Subkey {
		name = "signing subkey of " + name
	}
	files, repositories := []string{}, []string{}
	for _, source := range k.TrustedBy {
		files = append(files, source.File)
		for _, repository := range repositoriesOf(source) {
			if !slices.Contains(repositories, repository) {
				repositories = append(repositories, repository)
			}
		}
	}
	found, uses := d.LongList(fmt.Sprintf("%d places", len(files)), files), strings.Join(repositories, ", ")
	if k.Algorithm == "" {
		return []string{k.Manager, "not known", name, shortFingerprint(k.Fingerprint), "", found, uses, d.NotAssessed(k.NotRead)}
	}

	key := certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
	verdict := signingVerdict(d, v.Of(signingreport.PartSigningKey, signingreport.KeyItem(k, key)))
	if k.NotRead != "" {
		key += " (" + k.NotRead + ")"
	}
	expires := "never"
	if !k.Expires.IsZero() {
		expires = formatDate(k.Expires)
	}
	switch {
	case k.Revoked:
		verdict = d.NotAssessed("revoked")
	case k.Expired:
		verdict = d.NotAssessed("expired")
		expires += " (expired)"
	}
	return []string{k.Manager, key, name, shortFingerprint(k.Fingerprint), expires, found, uses, verdict}
}

// repositoriesOf names the repositories that use a key's file. A global keyring serves
// those that name no key of their own, which may be none.
func repositoriesOf(source signingreport.KeySource) []string {
	if source.AllRepositories && len(source.Repositories) == 0 {
		return []string{"none (each names a key of its own)"}
	}
	return source.Repositories
}

// listPurposes says what each of Secure Boot's lists is for, in the order they are listed.
var listPurposes = [][]string{
	{"PK", "the machine's main key, usually its maker's, which can change KEK"},
	{"KEK", "keys that can change the lists of trusted and refused software (db and dbx)"},
	{"db", "keys that boot software must be signed with"},
	{"MokListRT", "Machine Owner Keys, which this machine's administrator added for shim, the first boot program of most Linux distributions"},
}

// keyringPurposes says what each of the kernel's keyrings holds, in the order they are listed.
var keyringPurposes = [][]string{
	{".builtin_trusted_keys", "keys built into the kernel"},
	{".secondary_trusted_keys", "keys added after the kernel was built"},
	{".machine", "the Machine Owner Keys"},
	{".platform", "the firmware's keys"},
	{".ima", "keys for the signatures of files"},
}

// drawPurposes explains the lists or keyrings that hold a key, and only those.
func drawPurposes(title string, names []string, purposes [][]string, present func(name string) bool, d subject.Drawing) {
	rows := [][]string{}
	for _, purpose := range purposes {
		if present(purpose[0]) {
			rows = append(rows, purpose)
		}
	}
	if len(rows) > 0 {
		d.Subheading(title)
		d.NamedTable(4, names, rows)
	}
}

// secureBootStates says what each state means, where its name does not.
var secureBootStates = map[string]string{
	"not UEFI":   "not available, as the machine starts with BIOS, which has no Secure Boot",
	"off":        "off, which means that the firmware does not check what it starts",
	"setup mode": "setup mode, in which any program can add keys",
}

// drawSecureBoot lists Secure Boot's state and keys.
func drawSecureBoot(s *signingreport.SecureBoot, v *judgement.Report, d subject.Drawing) {
	if s == nil {
		return
	}
	d.Heading("SECURE BOOT")
	d.Explain("Secure Boot lets the firmware start only software that is signed by a key it trusts. A future quantum computer could " +
		"forge the signature of a classical key, and have this machine start altered software. This section lists the trusted keys.")
	state := s.State
	if meaning := secureBootStates[state]; meaning != "" {
		state = meaning
	}
	rows := [][]string{{"Secure Boot:", state}}
	if s.Note != "" {
		label := "Note:"
		if s.State == "not read" {
			label = "Reason:"
		}
		rows = append(rows, []string{label, s.Note})
	}
	// What the list leaves out is counted above it, to be read before it.
	if s.AllowedHashes > 0 {
		rows = append(rows, []string{"Allowed by hash:", wording.Count(s.AllowedHashes, "boot program")})
	}
	if s.RefusedHashes > 0 {
		rows = append(rows, []string{"Refused by hash:", wording.Count(s.RefusedHashes, "boot program")})
	}
	if s.RefusedCertificates > 0 {
		rows = append(rows, []string{"Refused certificates:", strconv.Itoa(s.RefusedCertificates)})
	}
	d.Table(2, rows)
	if s.Missing2023Certificates {
		d.Note("This machine trusts Microsoft's 2011 certificates, but not the 2023 ones that replace them. Boot software that " +
			"Microsoft signs only with the new certificates will not start.")
	}
	if len(s.Keys) == 0 {
		return
	}

	drawPurposes("What each list is for", []string{"LIST", "PURPOSE"}, listPurposes, func(name string) bool {
		return slices.ContainsFunc(s.Keys, func(k signingreport.SecureBootKey) bool { return k.Variable == name })
	}, d)
	d.Subheading("Trusted keys")
	d.NoteAt(4, "The firmware does not check end dates. An expired certificate still works, and is assessed.")
	table := [][]string{{"LIST", "ADDED BY", "SUBJECT", "KEY", "VALID TO", d.VerdictColumn()}}
	for _, k := range s.Keys {
		table = append(table, secureBootCells(k, v, d))
	}
	d.HeadedTable(4, layout.WithoutEmptyColumns(table))
}

// secureBootCells is the row of a key that Secure Boot trusts.
func secureBootCells(k signingreport.SecureBootKey, v *judgement.Report, d subject.Drawing) []string {
	if k.NotRead != "" {
		return []string{k.Variable, addedBy(k.Owner), "not known", "", "", d.NotAssessed(k.NotRead)}
	}
	subjectName, key, validTo := commonNameOf(k.Subject), "", ""
	if k.Kind == "RSA-2048" {
		subjectName = "a bare RSA key, no certificate"
	}
	if k.PublicKey != nil { // a record from a damaged file may lack it
		key = certinfo.KeyText(k.PublicKey.Algorithm, int(k.PublicKey.Bits), k.PublicKey.Curve)
	}
	if !k.NotAfter.IsZero() {
		validTo = formatDate(k.NotAfter)
		if k.PastNotAfter {
			validTo += " (expired)"
		}
	}
	return []string{k.Variable, addedBy(k.Owner), subjectName, key, validTo,
		signingVerdict(d, v.Of(signingreport.PartSecureBootKey, signingreport.SecureBootItem(k.Variable, k.SHA256Fingerprint)))}
}

// guid is the form of an identifier that has no name (see signingreport.SecureBootKey).
var guid = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

// addedBy names what added a key to the firmware's lists.
func addedBy(owner string) string {
	if guid.MatchString(owner) {
		return "not known (" + owner + ")"
	}
	return owner
}

// drawKernelKeys shows how the Linux kernel checks its modules, and the keys
// it trusts.
func drawKernelKeys(k *signingreport.KernelKeys, v *judgement.Report, d subject.Drawing) {
	if k == nil {
		return
	}
	d.Heading("KERNEL MODULE SIGNING")
	d.Explain("The Linux kernel can check the signatures of the modules, such as drivers, that it loads. A future quantum computer could " +
		"forge the signature of a classical key, and have the kernel load altered code. This section lists the keys that the kernel trusts.")
	signatures := k.ModuleSignatures
	if signatures == "checked, not required" {
		signatures = "checked, but a module without one can still load"
	}
	rows := [][]string{{"Kernel:", k.Kernel}, {"Module signatures:", signatures}}
	if k.RequiredBy != "" {
		rows = append(rows, []string{"Required by:", k.RequiredBy})
	}
	if k.Hash != "" {
		rows = append(rows, []string{"Signed with:", k.Hash + d.VerdictSuffix(v.Of(signingreport.PartKernelHash, k.Hash))})
	}
	// What the list leaves out is said above it, to be read before it.
	if k.Refused > 0 {
		refused := fmt.Sprintf("%d keys or hashes", k.Refused)
		if k.Refused == 1 {
			refused = "1 key or hash"
		}
		rows = append(rows, []string{"Refused:", refused})
	}
	if k.Note != "" {
		rows = append(rows, []string{"Keys not listed:", k.Note})
	}
	d.Table(2, rows)
	if len(k.Keys) == 0 {
		return
	}

	drawPurposes("What each keyring holds", []string{"KEYRING", "HOLDS"}, keyringPurposes, func(name string) bool {
		return slices.ContainsFunc(k.Keys, func(key signingreport.KernelKey) bool { return key.Keyring == name })
	}, d)
	d.Subheading("Trusted keys")
	if slices.ContainsFunc(k.Keys, func(key signingreport.KernelKey) bool { return key.Algorithm == "RSA" && key.Bits == 0 }) {
		d.NoteAt(4, "The kernel does not show the size of an RSA key.")
	}
	table := [][]string{{"NAME", "KEY", "KEYRINGS", d.VerdictColumn()}}
	for _, same := range sameKeys(k.Keys) {
		key, keyrings := same[0], []string{}
		for _, one := range same {
			keyrings = append(keyrings, one.Keyring)
		}
		text := certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve)
		judged := v.Of(signingreport.PartKernelKey, signingreport.KernelKeyItem(key.Keyring, key.Name, text))
		if key.Algorithm == "" {
			text = "not known"
		}
		table = append(table, []string{key.Name, text, strings.Join(keyrings, ", "), signingVerdict(d, judged)})
	}
	d.HeadedTable(4, table)
}

// sameKeys puts together the entries that are one key in several keyrings, which have the
// same identifier, name and kind. A key with no identifier stands alone.
func sameKeys(keys []signingreport.KernelKey) [][]signingreport.KernelKey {
	groups := [][]signingreport.KernelKey{}
	for _, key := range keys {
		at := slices.IndexFunc(groups, func(group []signingreport.KernelKey) bool {
			first := group[0]
			first.Keyring = key.Keyring
			return key.KeyID != "" && first == key
		})
		if at < 0 {
			groups = append(groups, []signingreport.KernelKey{key})
		} else {
			groups[at] = append(groups[at], key)
		}
	}
	return groups
}

// signingVerdict is a signing key's classification. Like a root's, the
// reason is shown only when it needs attention: every sound key has the same
// long reason (the publisher must move).
func signingVerdict(d subject.Drawing, v judgement.Verdict) string {
	if v.Classification == "" {
		return ""
	}
	return d.RootVerdict(v)
}

// formatDate writes a date as the reports do: 2026-12-13.
func formatDate(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}

// commonNameOf is the CN of a distinguished name, or the whole name if it
// has none.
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

// shortFingerprint is the last 16 hexadecimal digits of an OpenPGP
// fingerprint (the "long key ID" gpg shows), or the whole of a shorter one.
func shortFingerprint(fingerprint string) string {
	if len(fingerprint) == 40 { // OpenPGP version 4
		return fingerprint[24:]
	}
	if len(fingerprint) == 64 && strings.ToUpper(fingerprint) == fingerprint { // OpenPGP version 6: the first 16
		return fingerprint[:16]
	}
	if len(fingerprint) > 16 { // pkg's SHA-256 fingerprint
		return fingerprint[:16] + "…"
	}
	return fingerprint
}

// AddToCBOM adds each key as a public key, and says on the machine where
// each was found (hordwise:software-signing-key, hordwise:image-signing-key,
// hordwise:image-signing-policy, hordwise:secure-boot,
// hordwise:secure-boot-key, hordwise:kernel-module-signing and
// hordwise:kernel-key).
func (Subject) AddToCBOM(report *machinereport.Report, b subject.CBOM) {
	addSigningKeys(report.SigningKeys, b)
	addImageKeys(report.ImageSigning, b)
	addSecureBoot(report.SecureBoot, b)
	addKernelKeys(report.KernelKeys, b)
}

// addSigningKeys adds the keys the package managers trust to sign packages,
// each as a public key. A FreeBSD pkg key, of which only a fingerprint is
// kept, is a property only.
func addSigningKeys(keys []signingreport.Key, b subject.CBOM) {
	for _, k := range keys {
		places, locations := []string{}, []subject.Location{}
		for _, source := range k.TrustedBy {
			if strings.HasPrefix(source.File, "/") { // the rpm database is named in words
				locations = append(locations, subject.Location{Path: source.File})
			}
			place := source.File
			if len(source.Repositories) > 0 {
				place += " (for " + strings.Join(source.Repositories, ", ") + ")"
			}
			places = append(places, place)
		}
		text := k.Manager + " key in " + strings.Join(places, "; ")
		if k.Algorithm != "" {
			name := k.Name
			if name == "" {
				name = k.Fingerprint
			}
			if k.Subkey {
				name = "signing subkey of " + name
			}
			id := k.Fingerprint
			if id == "" && len(k.TrustedBy) > 0 { // a pkg "pubkey" file: named by its file
				id = k.TrustedBy[0].File
			}
			ref := b.AddPublicKey(subject.KeyComponent{
				Ref:  "signing-key:" + k.Manager + ":" + id,
				Name: name, ID: k.Fingerprint,
				Algorithm: k.Algorithm, Bits: int(k.Bits), Curve: k.Curve, Expires: k.Expires,
				Locations: locations,
			})
			text = ref + ": " + text
		} else if k.Fingerprint != "" {
			text += ", SHA-256 fingerprint " + k.Fingerprint
		}
		switch {
		case k.Revoked:
			text += "; revoked"
		case k.Expired:
			text += "; expired"
		case k.NotRead != "":
			text += "; kind of key not known: " + k.NotRead
		}
		b.AddMachineProperty(subject.Property{Name: "hordwise:software-signing-key", Value: text})
	}
}

var _ subject.Referring = Subject{}

// MachineRefs says that a machine depends on the keys it trusts, which many
// machines share (subject.Referring).
func (Subject) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "signing-key:"}, {Prefix: "image-signing-key:"}, {Prefix: "secure-boot-key:"}, {Prefix: "kernel-key:"}}
}

// addSecureBoot adds Secure Boot's state and its certificates and bare keys,
// each said on the machine with the list it is in.
func addSecureBoot(s *signingreport.SecureBoot, b subject.CBOM) {
	if s == nil {
		return
	}
	state := s.State
	if s.Note != "" {
		state += " (" + s.Note + ")"
	}
	if s.RefusedHashes > 0 || s.RefusedCertificates > 0 {
		state += fmt.Sprintf("; refused (dbx): %d hashes, %d certificates", s.RefusedHashes, s.RefusedCertificates)
	}
	b.AddMachineProperty(subject.Property{Name: "hordwise:secure-boot", Value: state})
	for _, k := range s.Keys {
		text := ""
		switch {
		case k.NotRead != "":
			text = k.Variable + ": not read: " + k.NotRead
		case k.Kind == "RSA-2048":
			bits := 0
			if k.PublicKey != nil {
				bits = int(k.PublicKey.Bits)
			}
			ref := b.AddPublicKey(subject.KeyComponent{
				Ref: "secure-boot-key:" + k.SHA256Fingerprint, Name: "Secure Boot " + k.Variable + " RSA key",
				ID: k.SHA256Fingerprint, Algorithm: "RSA", Bits: bits,
			})
			text = ref + " in " + k.Variable
		default:
			key := certinfo.PublicKeyReport{}
			if k.PublicKey != nil {
				key = *k.PublicKey
			}
			ref := b.AddCertificate(subject.CertificateComponent{
				Subject: k.Subject, Issuer: k.Issuer,
				NotBefore: k.NotBefore, NotAfter: k.NotAfter,
				SerialNumber: k.SerialNumber, Key: key,
				SignatureAlgorithm: k.SignatureAlgorithm, Fingerprint: k.SHA256Fingerprint,
			})
			text = ref + " in " + k.Variable
			if k.PastNotAfter {
				text += "; past its end date (firmware does not check)"
			}
		}
		if k.Owner != "" {
			text += "; owner " + k.Owner
		}
		b.AddMachineProperty(subject.Property{Name: "hordwise:secure-boot-key", Value: text})
	}
}

// addKernelKeys adds how Linux checks its modules and the keys in its
// keyrings, each as a public key, said on the machine with its keyring. The
// kernel does not show their sizes.
func addKernelKeys(k *signingreport.KernelKeys, b subject.CBOM) {
	if k == nil {
		return
	}
	text := "kernel " + k.Kernel + ": module signatures " + k.ModuleSignatures
	if k.RequiredBy != "" {
		text += " (by " + k.RequiredBy + ")"
	}
	if k.Hash != "" {
		text += "; hash " + k.Hash
	}
	if k.Note != "" {
		text += "; " + k.Note
	}
	b.AddMachineProperty(subject.Property{Name: "hordwise:kernel-module-signing", Value: text})
	for _, key := range k.Keys {
		ref := b.AddPublicKey(subject.KeyComponent{
			Ref: "kernel-key:" + key.Keyring + ":" + key.KeyID, Name: key.Name, ID: key.KeyID,
			Algorithm: key.Algorithm, Bits: int(key.Bits), Curve: key.Curve,
		})
		b.AddMachineProperty(subject.Property{Name: "hordwise:kernel-key", Value: ref + " in " + key.Keyring})
	}
}
