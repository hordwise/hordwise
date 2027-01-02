package subject

import (
	"slices"
	"time"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/trustreport"
)

// Classifier is the policy, as a subject sees it: it asks how one thing is
// judged, and gets a verdict. The policy decides by its rules; the subject
// never sees them.
type Classifier interface {
	// Classify judges one algorithm or protocol of a protocol ("pptp",
	// "ike", "ssh" ...), by its name and the primitives it is made of.
	Classify(protocol, name string, primitives []string) judgement.Verdict

	// ClassifyAs is Classify for an algorithm with a use ("key-establishment",
	// "end_entity" ...), when the policy has different rules for each use.
	ClassifyAs(protocol, use, name string, primitives []string) judgement.Verdict
}

// Findings is where a subject records what it found, as the policy
// collects it into the report's verdicts and summary lists.
type Findings interface {
	// Judge records the verdict on one item: part is the fixed name of the
	// list the item is in (the report package's Part constants), and item
	// is the item's identity in the facts. The writers find the verdict
	// again with the same two names.
	Judge(part, item string, verdict judgement.Verdict)

	// Note adds the verdict to the summary lists of the report (Compliant,
	// NonCompliant, NotCovered) as "category: name (reason)". An item that
	// needs no attention is not listed.
	Note(category, name string, verdict judgement.Verdict)
}

// ServerFindings is Findings for a network report. It can also add a
// finding that is not about one item with a verdict.
type ServerFindings interface {
	Findings

	// NoteLine adds a line to the non-compliant list as it is given, for
	// a finding about the report as a whole (the server prefers a
	// classical group to a post-quantum one). category and name place it
	// among the others.
	NoteLine(category, name, line string)
}

// Drawing is what a subject draws a report with. The implementation (in
// `output`) is the same for plain text, Markdown and a web page, so a
// subject never sees which: it asks for a heading, a table or a line, and
// the layout rules in `output` decide how each looks.
//
// # What belongs here, and what does not
//
// A method is here only when the format changes how the thing looks. That
// gives three groups, and no others:
//
//   - Text: the pieces a section is made of (headings, tables, lines).
//   - Standard blocks: the pieces every report has in the same place (the
//     summary lines, the findings, the notes and problems), whose look is
//     output's decision.
//   - Wording: how a verdict or an answer is written in a table cell,
//     which differs by format (marks in a web page, words in plain text).
//
// Anything built from these, such as a table of algorithms with their
// verdicts, is not a method: it is a function in package layout, written
// once on top of Drawing and shared by every subject. So Drawing does not
// grow with the number of subjects, only when a new kind of output is
// needed, and a subject's layout is never copied from another's.
type Drawing interface {
	// Section starts a section of a server's report, with the sentence
	// saying what it covers. An empty sentence means the standard one for
	// that title, which sections of the same name in other reports share. Heading starts a section of a host report,
	// Subheading a part of one, and Explain writes the sentence under a
	// heading that says what it is about, for a reader new to the subject.
	Section(title, sentence string)
	Heading(title string)
	// OpenTopic writes the heading of the topic being drawn (VPN) and its sentence, for
	// what stands above the first section in it. Heading does so by itself.
	OpenTopic()
	Subheading(title string)
	// Banner is the heading of a whole part of a report that has more than
	// one (SQL Server's two ways of starting TLS): in capitals for plain
	// text, which marks headings that way, and in sentence case for the
	// others.
	Banner(capitals, title string)
	Explain(sentence string)

	// Table writes rows of two columns, a name and a value, indented by
	// that many spaces in plain text. HeadedTable is a table whose first
	// row is the column names. NamedTable writes rows of several columns
	// under the given column names.
	Table(indent int, rows [][]string)
	HeadedTable(indent int, rows [][]string)
	NamedTable(indent int, names []string, rows [][]string)

	// List writes a section of bullet points, with the standard sentence
	// for its title; nothing if there are none (except for PROBLEMS, which
	// says "(none)").
	List(title string, items []string)

	// Line writes one line of text. Gap writes a blank line in plain text
	// (a web page spaces its parts itself). Label introduces the table or list
	// below it. Note writes a line that explains the report rather than
	// reports a finding (grey on a web page), indented like a table in
	// plain text (NoteAt: by that many spaces). Bullet writes one bullet
	// point.
	Line(indent int, text string)
	Gap()
	Label(indent int, text string)
	Note(text string)
	NoteAt(indent int, text string)
	Bullet(text string)

	// Finding writes one non-compliant finding as Findings does: what it is about, and
	// each problem on a line of its own under it.
	Finding(name, about string, problems []string)

	// Summary writes the two lines at the top of a server's report, and
	// Findings the policy's summary lists below them with the scan's own
	// problems. Notes writes the scan's notes together with the policy's
	// (v's), and Problems the scan's problems, as the lists at the end.
	Summary(s Summary)
	Findings(v *judgement.Report, problems []string)
	Notes(notes []string, v *judgement.Report)
	Problems(problems []string)

	// VerdictSuffix is the text added after a value to show its verdict
	// ("RSA 2048 bits [compliant]"), and VerdictCell what goes in a
	// verdict column; both are empty if the item was not judged.
	// NotAssessed is what stands in a verdict column for something the
	// policy did not judge, and NotAssessedSuffix the same after a value. RootVerdict shows a root key's verdict with the
	// reason only when it needs attention, and PolicyColumn a host row's
	// verdict with what else the program allows that the policy does not.
	VerdictSuffix(v judgement.Verdict) string
	VerdictCell(v judgement.Verdict) string
	NotAssessed(reason string) string
	NotAssessedSuffix(reason string) string
	RootVerdict(v judgement.Verdict) string
	PolicyColumn(v judgement.Verdict, also []string) string

	// ExtraReasonsCell is a verdict cell that gives the reasons beyond the
	// policy's rule names and "no post-quantum key exchange", which a
	// table with its own column for those leaves out.
	ExtraReasonsCell(v judgement.Verdict) string

	// ExtraReasons is the reasons of a verdict beyond the policy's rule
	// names and "no post-quantum key exchange", and ClassCell a cell of a
	// classification with the given reasons: for a cell that joins the
	// reasons of two verdicts.
	ExtraReasons(v judgement.Verdict) []string
	ClassCell(classification string, reasons []string) string

	// CellList is a cell that says several things: a list on a web page, and
	// separated by semicolons elsewhere. A verdict's own reasons are already.
	CellList(items ...string) string

	// LongList is a cell that names many things. On a web page it is a button with this
	// label, which opens them, unless there are only a few. Elsewhere it names them all.
	LongList(label string, items []string) string

	// AddReason adds to a verdict's cell something the scan knows of it, as
	// one more reason ("not offered").
	AddReason(cell, reason string) string

	// AnswerText turns a readiness answer into words, and TopicText a machine's
	// answer for a whole topic ("partly ready"). YesNo writes a true
	// or false as "yes" or "no", and NoneIfEmpty an empty value as
	// "(none)": every report writes them the same way. VerdictColumn
	// is the name of a verdict column in a table.
	AnswerText(answer string) string
	TopicText(answer string) string
	YesNo(value bool) string
	NoneIfEmpty(value string) string
	VerdictColumn() string
}

// CBOM is what a subject builds the Cryptography Bill of Materials with.
// It describes what the subject found in its own words; the CBOM package
// turns that into CycloneDX components, so a subject knows nothing of the
// CycloneDX format.
type CBOM interface {
	// AddProtocol adds a component for a protocol, or for one connection
	// of it, that was found.
	AddProtocol(p ProtocolComponent)

	// AddTLS adds the components of a TLS report: a protocol component for
	// each supported version, with the groups, signature schemes, cipher
	// suites and certificates it uses. Many protocols carry TLS, and the
	// CBOM builds the same components for each; mode tells them apart.
	AddTLS(report *tlsreport.Report, mode TLSMode)

	// AddTLSClient adds the components of a TLS client's offer (a protocol
	// component for each version it offered, with the groups, signature
	// schemes and cipher suites) and describes the client, with the server
	// name it asked for, its application protocols and its session
	// features. A TLS client has more of these than the CBOM could take
	// from a neutral description, so like AddTLS this is a service.
	AddTLSClient(report *netreport.Client)

	// DescribeClient says in the CBOM what kind of client connected
	// ("SSH client OpenSSH_9.6"), and adds facts about it as properties.
	DescribeClient(description string, properties []Property)

	// AddNotes adds the scan's notes and problems, which the CBOM keeps
	// among its own properties.
	AddNotes(notes, problems []string)

	// AddApplication adds a component for a program or archive that was
	// found, and gives its reference.
	AddApplication(a ApplicationComponent) string

	// ProvidesPostQuantumTLS says that the component can negotiate the
	// post-quantum TLS key exchange (X25519MLKEM768).
	ProvidesPostQuantumTLS(ref string)

	// ProvidesPostQuantumSSH says that the component can negotiate a
	// post-quantum SSH key exchange (mlkem768x25519-sha256 and
	// sntrup761x25519-sha512).
	ProvidesPostQuantumSSH(ref string)

	// AddPublicKey adds a component for a public key (or a private key, for
	// a key file, described from its public part) and its algorithm, and
	// gives its reference.
	AddPublicKey(k KeyComponent) string

	// AddCertificate adds a component for an X.509 certificate, with its
	// public key and signature algorithm, and gives its reference
	// ("certificate:<fingerprint>"). A certificate added twice is one
	// component.
	AddCertificate(c CertificateComponent) string

	// AddMachineProperty adds a fact about the machine to its own component,
	// after those already there, where the CBOM has no field for it.
	AddMachineProperty(p Property)
}

// Location is a place on the machine where a component was found.
type Location struct {
	// Path is the file (or folder, or Windows registry key). For something
	// inside an archive, it is the archive's path, "!" and the path inside.
	Path string
	// Context says more where the path alone could mislead, such as the
	// container that the path is in. It is usually empty.
	Context string
}

// LocationsOf gives paths that need no more said about them as locations.
func LocationsOf(paths ...string) []Location {
	locations := []Location{}
	for _, path := range paths {
		locations = append(locations, Location{Path: path})
	}
	return locations
}

// KeyComponent describes a key for the CBOM.
type KeyComponent struct {
	// Ref is the component's unique name ("signing-key:apt:<fingerprint>"),
	// Name what it is called and ID a fingerprint, if there is one.
	Ref, Name, ID string
	// Algorithm is "RSA", "ECDSA", "Ed25519" and so on, with the size or
	// the curve where it has one.
	Algorithm string
	Bits      int
	Curve     string
	// Expires is when the key stops being valid; zero for never or not
	// known.
	Expires time.Time
	// Private says that it is a private key, whose public part is what is
	// described: the secret is never read.
	Private bool
	// PublicHalf is, for a private key, the references of the public key or
	// the certificate that it belongs to. Naming a certificate names its
	// public key too. One key file can serve several certificates: add it once
	// for each, with the same Ref.
	PublicHalf []string
	// Locations are the files the key is in, if it was found in any.
	Locations  []Location
	Properties []Property
}

// PrivateKeyPrefix starts the reference of every private key, whichever part
// of the scan found it, so that one file is one component. The machine
// depends on these, and they are never shared between machines (see
// package certfiles, which says so for all of them).
const PrivateKeyPrefix = "private-key:"

// PrivateKeyRef is the reference of a private key file. container is the
// running container whose path it is, or "" for the machine's own.
func PrivateKeyRef(path, container string) string {
	return PrivateKeyPrefix + container + path
}

// HeldKey describes the private key of a certificate that is in the CBOM already, for AddPublicKey.
// certificate is its component's reference, and name what the certificate is called. The
// certificate's public key describes the private one, as the secret is never read.
//
// location and provider are as in certreport.MachineCertificate. A key that Windows holds has no
// path, and says where it is held instead. known is false if the location says that no key is known.
func HeldKey(location, provider, container, certificate, name, fingerprint string, public certinfo.PublicKeyReport) (key KeyComponent, known bool) {
	key = KeyComponent{
		Algorithm: public.Algorithm, Bits: int(public.Bits), Curve: public.Curve,
		Private: true, PublicHalf: []string{certificate},
	}
	switch {
	case location == certreport.KeyInFile && provider != "":
		key.Ref, key.Name = PrivateKeyRef(provider, container), provider
		key.Locations = []Location{{Path: provider, Context: container}}
	case certreport.KeyHeldByWindows(location):
		// The same certificate can be in several stores. Its key is one, unless
		// the stores say that it is held in different places.
		key.Ref = PrivateKeyPrefix + fingerprint + "@" + location
		key.Name = "private key of certificate " + name
		key.Properties = []Property{
			{Name: "hordwise:private-key-held-in", Value: location},
			{Name: "hordwise:private-key-provider", Value: provider},
		}
	default:
		return KeyComponent{}, false // not found, or not looked for
	}
	return key, true
}

// CertificateComponent describes an X.509 certificate for the CBOM.
type CertificateComponent struct {
	// Name is how the certificate is called; the CBOM makes one up from the
	// subject, a host name or the fingerprint if it is empty.
	Name, Subject, Issuer string
	NotBefore, NotAfter   time.Time
	// SerialNumber, SubjectKeyID and AuthorityKeyID are in hexadecimal; empty
	// if not known. DNSNames are the names in the subject alternative name.
	SerialNumber, SubjectKeyID, AuthorityKeyID string
	DNSNames                                   []string
	// Details holds the extensions, the hash without the signature and the
	// whole certificate; nil where they are not known (public roots from a
	// trust store).
	Details *certinfo.CertificateDetails
	// Key is the certificate's own public key, SignatureAlgorithm how it was
	// signed and IssuerKey the key that signed it, if known.
	Key                certinfo.PublicKeyReport
	SignatureAlgorithm string
	IssuerKey          *certinfo.PublicKeyReport
	// Fingerprint is the SHA-256 of the certificate, in lower-case
	// hexadecimal.
	Fingerprint string
	// FromTrustStore says it is a root found in the scanning machine's
	// trust store. IssuerFingerprint is the certificate that signed it, if
	// known, and IssuerMatch how that was found.
	FromTrustStore    bool
	IssuerFingerprint string
	IssuerMatch       string
	// Locations are the files or stores it was found in, if any. A
	// certificate added twice has the locations of both.
	Locations []Location
}

// ApplicationComponent describes a program that was found, for the CBOM.
type ApplicationComponent struct {
	// Ref is the component's unique name ("go:/usr/bin/x@go1.24"), Name
	// what it is called, Version its version and PURL its package URL
	// (empty for none).
	Ref, Name, Version, PURL string
	// Library says to describe it as a library, not an application (a
	// library found inside a Java archive), and Framework as a framework
	// (a Java installation).
	Library, Framework bool
	// Description and Publisher say more about it, if known.
	Description, Publisher string
	// Properties are the facts about it the CBOM has no field for.
	Properties []Property
	// Locations are where it is on the machine.
	Locations []Location
}

// TLSMode says which way of starting TLS a TLS report is for, so that two
// TLS reports of one server (SQL Server's two ways of starting TLS, or a
// redirect's) get different references and names. The zero value is
// ordinary TLS.
type TLSMode struct {
	// RefPart goes in the reference ("protocol:<RefPart>:TLS 1.2"), and
	// Label in names and findings, so readers can tell them apart.
	RefPart, Label string
}

// ProtocolComponent describes one protocol, or one connection using it,
// for the CBOM.
type ProtocolComponent struct {
	// Ref is the component's unique name in the CBOM ("protocol:pptp"),
	// Name what it is called and Description what it says about itself.
	Ref, Name, Description string

	// Kind is the protocol's type in the CBOM: "ike" for IKE and IPsec,
	// "tls" for TLS, "other" for a protocol the CBOM has no type for.
	Kind string

	// Version is the protocol's version ("2" for IKEv2).
	Version string

	// Properties are facts about it that the CBOM has no field for, kept
	// as name and value pairs so nothing found is lost. Names start with
	// "hordwise:".
	Properties []Property

	// IKEv2 are the algorithms an IKEv2 connection or server allows, by
	// transform type; the CBOM lists them as the transform types of IKEv2
	// and adds a component for each algorithm.
	IKEv2 *IKETransforms

	// CipherSuites are the TLS cipher suites it allows; the CBOM adds a
	// component for the algorithms of each.
	CipherSuites []CipherSuite

	// Assets are the algorithms and keys it allows or uses, as a
	// component each, which the protocol's component points at, in this
	// order.
	Assets []Asset
}

// CipherSuite is a TLS cipher suite a protocol allows.
type CipherSuite struct {
	Name       string
	Primitives []string // what it is made of, as the policy knows it
	// ID is its two code bytes as hex ("0xC02F"), or "" if not known.
	ID string
}

// Asset is something a protocol component points at: an Algorithm or a
// Key.
type Asset interface{ asset() }

// IKETransforms are the algorithms IKEv2 allows, by transform type, with
// their IANA numbers. Additional are the additional key exchanges of RFC
// 9370, which is where the post-quantum ones go; the CBOM lists them with
// the key exchanges.
type IKETransforms struct {
	Encryption, PRF, Integrity, KeyEstablishment, Additional []ikereport.AlgorithmReport
}

// Property is a name and a value in a CBOM component.
type Property struct {
	Name, Value string
}

// Algorithm is an algorithm a protocol allows, by name and the
// primitives (the building blocks the policy knows) it is made of.
type Algorithm struct {
	// Ref is its unique name in the CBOM. Leave it empty to have it made
	// from the name ("algorithm:" and the name). A name that two roles
	// share (SSH's "none" cipher and "none" MAC) needs a Ref.
	Ref        string
	Name       string
	Role       Role
	Primitives []string

	// ID is the number the protocol uses for it (IKE's), if any.
	ID string
}

// Role is what an algorithm is used for, which decides how the CBOM
// describes it.
type Role string

const (
	KeyEstablishment Role = "key exchange"
	Signature        Role = "signature" // signature schemes, host key algorithms
	Encryption       Role = "encryption"
	MAC              Role = "mac"  // message authentication, integrity and PRF
	Hash             Role = "hash" // IKE signature hashes
)

// Key is a public key a protocol uses, such as an SSH host key, with the
// certificate that vouches for it if there is one.
type Key struct {
	// Ref is its unique name in the CBOM, Name what it is called and ID
	// its fingerprint.
	Ref, Name, ID string

	// Algorithm is "RSA", "ECDSA" or "Ed25519"; Bits is its size and
	// Curve its curve, for the kinds that have them.
	Algorithm string
	Bits      int
	Curve     string

	// Certificate is set if the key has one.
	Certificate *Certificate

	// Locations are the files the key is in, if it was found in any.
	Locations []Location
}

// Certificate vouches for a Key. Times are RFC 3339; one that is not
// (an unlimited validity) is left out of the CBOM.
type Certificate struct {
	Ref, Name           string
	Subject, Issuer     string
	NotBefore, NotAfter string
	Format              string // "X.509" or "OpenSSH"
	Properties          []Property
}

func (Algorithm) asset() {}
func (Key) asset()       {}

// RootCertificate describes a trusted root as a certificate component: a
// root signs itself, so its issuer is its own subject and its key is the key
// that signed it. The details are there only for roots that are not in the
// distribution's list (see trustreport.Root).
func RootCertificate(root trustreport.Root) CertificateComponent {
	key := root.PublicKey
	return CertificateComponent{
		Subject:            root.Subject,
		Issuer:             root.Subject,
		NotBefore:          root.NotBefore,
		NotAfter:           root.NotAfter,
		Key:                key,
		SignatureAlgorithm: root.SignatureAlgorithm,
		IssuerKey:          &key,
		Fingerprint:        root.SHA256Fingerprint,
		SerialNumber:       root.SerialNumber,
		SubjectKeyID:       root.SubjectKeyID,
		Details:            root.Details,
	}
}

// TLSAssets are the key exchange groups and signature schemes that a TLS
// version can use, of those a setting allows for TLS as a whole. The
// post-quantum ones exist only in TLS 1.3, so a component for an older version
// must not point at them: whoever searches the CBOM for ML-KEM would count it.
func TLSAssets(version string, allowed []Algorithm) []Asset {
	assets := []Asset{}
	for _, algorithm := range allowed {
		postQuantum := slices.ContainsFunc(algorithm.Primitives, catalogue.IsPostQuantum)
		if version == "TLS 1.3" || !postQuantum {
			assets = append(assets, algorithm)
		}
	}
	return assets
}
