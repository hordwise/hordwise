package output

// This file gives a short message in a web page a "?" button that explains
// it. A cell is small, and some messages need a paragraph to explain, so
// the report says it in a few words and the longer account opens when the
// reader clicks the "?" (or reads it as a tooltip, by hovering over it).
//
// The short message is what every format shows, and what is saved: the
// explanation lives here, in helpEntries, and is added by the web page.
// Text and Markdown have no popups. There, a message that needs explaining
// everywhere has a sentence of its own (inText), written under the table.
//
// To explain another message: say it briefly where it is made, then add an
// entry here with the longer text. Write the text for someone who knows
// what the report is about but not the cause of this message.
//
// Like a popup (popup.go) the help is a mark in the cell's text, drawn by
// htmlText and htmlCell, and opens in the same kind of popover.

import (
	"fmt"
	"html"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/judge/policy"
)

// helpEntry is one explained message.
type helpEntry struct {
	shown string // what the cell says
	help  string // the explanation
	// atEnd says the entry explains a whole cell, not the phrase: shown is
	// a phrase that tells the entry applies, the cell is left as it
	// is, and the "?" goes at its end. Only the first such entry that
	// applies to a cell is used, so list the more particular ones first.
	atEnd bool
	// alone says that shown is the whole of a reason, in a table that names the algorithm
	// in a column of its own ("SHA-224", "being phased out"). It is not looked for inside
	// a longer reason.
	alone bool
	// sections, if not nil, are the only sections of a report that the entry is for, by
	// their titles: what is said there would be wrong, or out of place, in another.
	sections []string
	// notIn, if not nil, are the only sections that the entry is not for.
	notIn []string
	// endsReason says that shown is explained only where it ends a reason, and not where
	// more words follow: "quantum-vulnerable" is not "quantum-vulnerable root key".
	endsReason bool
	// inText is the sentence that explains it under a table in text and
	// Markdown (explainBelow), "" for a message that is clear enough there.
	inText string
}

// everywhere says whether the entry is for every section of a report.
func (entry helpEntry) everywhere() bool { return entry.sections == nil && entry.notIn == nil }

// isFor says whether the entry is for the section with this title.
func (entry helpEntry) isFor(title string) bool {
	return (entry.sections == nil || slices.Contains(entry.sections, title)) && !slices.Contains(entry.notIn, title)
}

// The sections that are only about key establishment, and only about proof of identity.
var (
	keyEstablishmentSections = []string{"KEY ESTABLISHMENT", "CIPHER SUITES"}
	authenticationSections   = []string{"SIGNATURE SCHEMES", "CERTIFICATES", "CERTIFICATES AND KEYS", "HOST KEYS", "HOST KEY ALGORITHMS", "AUTHENTICATION"}
	// dataCertificateSections are sections of a host report with certificates of two kinds: some
	// prove who somebody is, and some protect data (certreport.StoreProtectsData).
	dataCertificateSections = []string{"MACHINE CERTIFICATES", "CERTIFICATE FILES", "WINDOWS CERTIFICATE STORES"}
	// dataKeySections are those with keys that only protect data.
	dataKeySections = []string{"ENCRYPTION KEYS"}
)

// helpTitle is the title that says which explanations fit what is being written: the topic's
// in a host report, except for a section that has an explanation of its own.
func (text *document) helpTitle() string {
	if slices.Contains(dataCertificateSections, text.partTitle) || slices.Contains(dataKeySections, text.partTitle) {
		return text.partTitle
	}
	return text.sectionTitle
}

var helpEntries = []helpEntry{
	{
		shown: judgement.ClassicalCertificateReason,
		help:  "A future quantum computer could break the key. The policy accepts it for now, because post-quantum certificates and keys are not yet widely available.",
		inText: "\u201cClassical, accepted for now\u201d means that a future quantum computer could break the key. " +
			"The policy accepts it for now, because post-quantum certificates and keys are not yet widely available.",
	},
	{
		// The reasons that the standard policy gives for a fallback.
		shown: judgement.FallbackReason,
		help: "The policy accepts this so that connections still work when the other side does not support post-quantum. " +
			"A future quantum computer could decrypt recorded traffic from those connections.",
		inText: "\u201cClassical fallback\u201d marks what the policy accepts so that connections still work when the other side does not support post-quantum. " +
			"A future quantum computer could decrypt recorded traffic from those connections.",
	},
	{
		shown:  judgement.TLS12FallbackReason,
		help:   "The policy accepts this" + fmt.Sprintf(oldVersionHelp, "TLS"),
		inText: "\u201cTLS 1.2 fallback\u201d marks what the policy accepts" + fmt.Sprintf(oldVersionHelp, "TLS"),
	},
	{
		shown:  judgement.DTLS12FallbackReason,
		help:   "The policy accepts this" + fmt.Sprintf(oldVersionHelp, "DTLS"),
		inText: "\u201cDTLS 1.2 fallback\u201d marks what the policy accepts" + fmt.Sprintf(oldVersionHelp, "DTLS"),
	},
	{
		// The reason the standard policy gives for PKCS1-v1.5.
		shown: "PKCS1-v1.5: older padding",
		help: "PKCS1-v1.5 is an older way of preparing data for an RSA signature. " +
			"The policy prefers RSA-PSS, but PKCS1-v1.5 is still widely used, especially in certificates.",
		inText: "PKCS1-v1.5 is an older way of preparing data for an RSA signature. " +
			"The policy prefers RSA-PSS, but PKCS1-v1.5 is still widely used, especially in certificates.",
	},
	{
		// Said of key establishment and of certificates and keys, whose risks differ. This one is
		// for key establishment, the next for the others, the third for certificates that can protect data,
		// and the last for the sections with both.
		shown:      policy.QuantumReason,
		endsReason: true,
		sections:   keyEstablishmentSections,
		help:       "A future quantum computer could break this, and decrypt traffic recorded today.",
		inText:     "\u201cQuantum-vulnerable\u201d means that a future quantum computer could break it, and decrypt traffic recorded today.",
	},
	{
		shown:      policy.QuantumReason,
		endsReason: true,
		sections:   authenticationSections,
		help:       "A future quantum computer could break this, and forge proof of identity. " + futureRiskHelp,
		inText:     "\u201cQuantum-vulnerable\u201d means that a future quantum computer could break it, and forge proof of identity. " + futureRiskHelp,
	},
	{
		shown:      policy.QuantumReason,
		endsReason: true,
		sections:   dataCertificateSections,
		help:       "A future quantum computer could break this. " + dataCertificateHelp,
		inText:     "\u201cQuantum-vulnerable\u201d means that a future quantum computer could break it. " + dataCertificateHelp,
	},
	{
		shown:      policy.QuantumReason,
		endsReason: true,
		sections:   dataKeySections,
		help:       "A future quantum computer could break this. " + dataKeyHelp,
		inText:     "\u201cQuantum-vulnerable\u201d means that a future quantum computer could break it. " + dataKeyHelp,
	},
	{
		shown:      policy.QuantumReason,
		endsReason: true,
		notIn:      slices.Concat(keyEstablishmentSections, authenticationSections, dataCertificateSections, dataKeySections),
		help:       "A future quantum computer could break this. " + bothRisksHelp,
		inText:     "\u201cQuantum-vulnerable\u201d means that a future quantum computer could break it. " + bothRisksHelp,
	},
	{
		shown:  judgement.RootKeyReason,
		help:   "A future quantum computer could break this key. Only the certificate authority can replace it.",
		inText: "\u201cQuantum-vulnerable root key\u201d means that a future quantum computer could break the key. Only the certificate authority can replace it.",
	},
	{
		shown:  judgement.PublisherKeyReason,
		help:   "A future quantum computer could break this key. Only the publisher can replace it.",
		inText: "\u201cQuantum-vulnerable signing key\u201d means that a future quantum computer could break the key. Only the publisher can replace it.",
	},
	{
		// VNC's security types.
		shown:    "VeNCrypt",
		atEnd:    true,
		sections: []string{"SECURITY TYPES"},
		help:     veNCryptHelp,
		inText:   veNCryptHelp,
	},
	{
		// The reasons that the standard policy gives for PPTP, and for Oracle Net without TLS.
		shown:  "broken login and encryption",
		help:   pptpHelp,
		inText: pptpHelp,
	},
	{
		shown:  "not protected by TLS",
		help:   oracleNetHelp,
		inText: oracleNetHelp,
	},
	{
		// The reason of key establishment without forward secrecy.
		shown: judgement.RecordedTrafficReason,
		help:  "Anyone who obtains the private key, by theft or with a future quantum computer, can decrypt recorded traffic.",
		inText: "\u201cRecorded traffic is at risk\u201d means that anyone who obtains the private key, by theft or with a future quantum computer, " +
			"can decrypt recorded traffic.",
	},
	{
		// The reasons that the standard policy gives for ciphers with a 128-bit key, for CBC and CTR, and for
		// those two in SSH and IKE where a weak MAC is on offer.
		shown:  "weaker against quantum computers",
		help:   key128Help,
		inText: key128Help,
	},
	{
		shown:  "no built-in integrity check",
		help:   aeadHelp,
		inText: aeadHelp,
	},
	{
		shown:  "can be used with a weak integrity algorithm",
		help:   weakMACHelp,
		inText: weakMACHelp,
	},
	{
		// The reasons that the standard policy gives for the older hashes and for DSA.
		shown:  "SHA-224: being phased out",
		help:   sha224Help,
		inText: sha224Help,
	},
	{
		shown:  "HMAC-SHA-1: being phased out",
		help:   hmacSHA1Help,
		inText: hmacSHA1Help,
	},
	{
		// SHA-1 in an SSH key establishment method, where it signs nothing.
		shown:  "SHA-1: being phased out",
		help:   sha1ExchangeHelp,
		inText: sha1ExchangeHelp,
	},
	{
		shown:  "no longer safe for signatures", // SHA-1 alone has this reason, and DSA the next
		help:   sha1Help,
		inText: sha1Help,
	},
	{
		shown:  "no longer approved",
		help:   dsaHelp,
		inText: dsaHelp,
	},
	{
		// SHA-224 or HMAC-SHA-1.
		shown:  "being phased out",
		alone:  true,
		help:   phasedOutHelp,
		inText: phasedOutHelp,
	},
	{
		// The reason that the standard policy gives for UMAC-64.
		shown:  "short 64-bit integrity check",
		help:   umac64Help,
		inText: umac64Help,
	},
	{
		shown: "in which Java does not support ML-KEM, ML-DSA, EdDSA or X25519",
		help: "This machine is in FIPS mode, where Java takes its cryptography from the system's NSS library through a link called `SunPKCS11`. " +
			"That link could not use ML-KEM, ML-DSA, EdDSA or X25519 in the versions tested (Java 21 and 25 with NSS 3.124), even if NSS itself supports them. " +
			"Hordwise assumes the same of other versions.",
	},
	{
		shown: ", but installed software links to it",
		atEnd: true,
		help: "No running program had loaded this library when the scan ran, but programs installed on this machine are built to load it (they \u201clink\u201d to it) and will load it whenever they start. " +
			"A library like that still counts towards the PQ readiness answer at the top of the report, because those programs can start at any time.",
	},
	{
		// The same after a scan that could not see every running program: first,
		// as its words include the next entry's.
		shown: "seen using it, and no installed software was found that links to it",
		atEnd: true,
		help: "No running program was seen to have loaded this library, and the scan found no installed program built to load it at runtime. " +
			"However, a program that Hordwise could not look into may be using the library, as Hordwise was not run as root or administrator. " +
			"To be safe, the library counts towards the PQ readiness answer at the top of the report.",
	},
	{
		shown: ", and no installed software was found that links to it",
		atEnd: true,
		help: "No running program had loaded this library, and the scan found no installed program built to load it at runtime. " +
			"This report assumes that the library is unused, and does not count it towards the PQ readiness answer at the top of the report. " +
			"If nothing on the machine is using any such software, Hordwise counts everything it found instead.",
	},
	{
		shown: ", but installed software may link to it, as the disk was not fully searched",
		atEnd: true,
		help: "The scan cannot say whether installed software is built to load this library, as only some of the disk was searched (a folder was left out with `--skip-path` or the search was limited with `--search-path`). " +
			"Search the whole disk to find out.",
	},
	{
		shown: "seen using it",
		atEnd: true,
		help:  notSeenHelp,
	},
	{
		shown: "not seen running",
		atEnd: true,
		help:  notSeenHelp,
	},
	{
		shown: notFromPackageMark,
		help: "The package manager (`rpm`, `dpkg` and so on) did not install this file, which means that system updates will not replace it. " +
			"It may have come with another program, been put there by another installer such as `pip` or a vendor's setup program, or been installed by hand. " +
			"Whoever installed it has to update it.",
	},
	{
		shown: "FIPS mode: its FIPS provider",
		atEnd: true,
		help: "In FIPS mode OpenSSL does its cryptography in a separate FIPS provider module, and can use only the algorithms that module has. " +
			"The module has a version of its own, which can be older than OpenSSL: RHEL 9's FIPS provider is 3.0.7, which has no ML-KEM (it came with 3.5), whatever the version of the OpenSSL beside it. " +
			"For that reason the answer here is the provider's, not OpenSSL's. " +
			"Outside FIPS mode OpenSSL uses its default provider, and its own version decides.",
	},
	// The reasons of subject/goprog (fipsReason).
	{
		shown: "programs built with Red Hat's version of Go",
		atEnd: true,
		help: "Red Hat has its own version of Go, which is also used by AlmaLinux and similar systems. " +
			"On a machine in FIPS mode, programs built with it use the system's OpenSSL instead of Go's own cryptography. " +
			"Before Go 1.27, they do not support ML-KEM in that mode, even if OpenSSL does.",
	},
	{
		shown: "programs built with Microsoft's version of Go",
		atEnd: true,
		help: "Microsoft has its own version of Go. " +
			"On Linux, programs built with it use the system's OpenSSL instead of Go's own cryptography. " +
			"Before Go 1.26, they do not support ML-KEM in FIPS mode, even if OpenSSL does.",
	},
	{
		shown: "its `openssl.cnf` allows only the algorithms of its FIPS provider",
		atEnd: true,
		help: "This OpenSSL's settings file, `openssl.cnf`, makes it do its cryptography in a separate FIPS provider module, and it can then use only the algorithms that module has. " +
			"This does not depend on the machine being in FIPS mode. The module has a version of its own, which is often older than OpenSSL: the validated 3.1.2 has no ML-KEM, which came with 3.5. " +
			"For that reason the answer here is the provider's, not OpenSSL's.",
	},
	{
		shown: ", and the crypto policy allows it",
		atEnd: true,
		help: "This library supports ML-KEM, and the crypto policy it follows allows at least one ML-KEM key establishment method. " +
			"Whether a connection offers ML-KEM also depends on the settings of the program that uses the library. " + cryptoPolicyHelp,
	},
	{
		shown: ", and it does not follow the crypto policy",
		atEnd: true,
		help: "The crypto policy neither allows nor blocks ML-KEM for this library, as the library does not read it. " +
			"This is usual for a copy that came with another program or was built by hand. " +
			"Hordwise judges it by what the library supports, but the settings of the program that uses it may allow less. " + cryptoPolicyHelp,
	},
	{
		// strongSwan and Libreswan (subject/vpn).
		shown: "supports ML-KEM, if its settings ask for it",
		atEnd: true,
		help: "This version of the VPN software supports ML-KEM. " +
			"A connection uses it only if its settings ask for it, as the software does not offer ML-KEM by default. " +
			"The Connections part shows which connections do.",
	},
	{
		// Botan and wolfSSL (subject/libraries), and an SSH client whose settings put a
		// classical method first (subject/openssh). Before the next entry, whose words
		// it includes.
		shown: "supports ML-KEM, but tries classical first",
		atEnd: true,
		help: "When this software connects to a server, its settings try a classical key establishment method first. " +
			"A server that accepts it, as most do, then uses that method, not ML-KEM. " +
			"ML-KEM is used only if the server does not accept the classical one, or if a program or user changes the settings. " +
			"The scan cannot tell whether either applies, which is why the answer is \u201cunknown\u201d.",
	},
	{
		shown: "supports ML-KEM",
		atEnd: true,
		help:  supportsHelp,
	},
	{
		shown: "offers X25519MLKEM768",
		atEnd: true,
		help: "A program that carries its own TLS (a Go program, a Java installation) is judged on what its connections do. " +
			"\u201cOffers X25519MLKEM768\u201d means that in an ordinary connection, with no special settings, the program includes the hybrid key establishment method X25519MLKEM768 (X25519 combined with ML-KEM-768) among the choices it gives the server. A server that supports it can then agree to it. " +
			"A library, by contrast, is judged on what its code supports, because what it offers depends on the program using it.",
	},
	{
		// An older .NET Framework program (subject/dotnetprog).
		shown: "does not use TLS 1.3 by default",
		atEnd: true,
		help: "This program was built for an older version of the .NET Framework. Such a program does not ask for TLS 1.3, which post-quantum key establishment needs. " +
			"Windows chooses the TLS versions instead if `SystemDefaultTlsVersions` is 1 in the registry. From .NET Framework 4.8, setting `SchUseStrongCrypto` to 1 also allows TLS 1.3. " +
			"The .NET Framework part of Platforms shows both settings.",
	},
	{
		// The sentence at the top of the TLS part of the CRYPTO POLICY
		// section (subject/cryptopolicy).
		shown: "the system's own libraries",
		help: "OpenSSL, GnuTLS, NSS, libssh, OpenSSH and Java follow the crypto policy if they came from the distribution's packages, as do the programs that use them. " +
			"It does not cover programs with their own TLS (such as Go programs), or libraries and Java versions that were installed by hand or came with other software. " +
			"Programs built with Red Hat's version of Go are not covered either. In FIPS mode they use OpenSSL's cryptography, but the TLS is still Go's own. " +
			"Hordwise judges those separately, in the software tables.",
	},
}

// labelHelp explains labels in a table of details, on a web page: the "?" goes beside the
// label, as the explanation is the same whatever the value.
var labelHelp = map[string]string{
	"Host name requested:": "A client can name the host that it wants to reach, as one server may serve several. " +
		"This is called SNI (Server Name Indication).",
	"Application protocols:": "A client can list the protocols that it wants to use inside the encrypted connection, such as `h2` for HTTP/2. " +
		"This is called ALPN (Application-Layer Protocol Negotiation).",
}

// helpForLabel is the "?" button of a label, or "" for one that needs none.
func helpForLabel(label string) string {
	help, found := labelHelp[label]
	if !found {
		return ""
	}
	return helpHTML(strings.TrimSuffix(label, ":"), help)
}

// The explanations of the standard policy's reasons for ciphers, hashes and DSA. They serve as the popup
// and as the sentence under a table. Each says which algorithm it is about, as a reason
// can be shared by more than one.
const (
	// oldVersionHelp is the end of a sentence, with TLS or DTLS to fill in.
	oldVersionHelp = " so that connections still work when the other side does not support %[1]s 1.3. " +
		"%[1]s 1.2 has no post-quantum key establishment, which means that a future quantum computer could decrypt recorded traffic from those connections."

	futureRiskHelp = "This is a future risk: it does not put traffic recorded today at risk."
	bothRisksHelp  = "Key establishment is a risk today, as traffic can be recorded now. Authentication is a future risk."

	dataCertificateHelp = "This is a risk today for the certificates that open encrypted disks, files, messages and backups, " +
		"such as those of recovery agents and of EFS users, as what they open can be copied now. For the others, it is a future risk."

	dataKeyHelp = "This is a risk today, as files, messages and backups that were encrypted with the key can be copied now, and opened later."

	sha1ExchangeHelp = "SHA-1 is no longer safe for signatures, and is being phased out for every use. The policy prefers a method with SHA-256 or SHA-512."

	veNCryptHelp = "VeNCrypt is how VNC uses TLS. The X509 types use a certificate, and the TLS types are anonymous."

	pptpHelp = "PPTP logins usually use MS-CHAPv2, and its encryption (MPPE) uses RC4. Both are broken."

	oracleNetHelp = "Without TLS, connections use unauthenticated Diffie-Hellman, or no encryption at all."

	key128Help = "A future quantum computer could weaken ciphers that have a 128-bit key, such as AES-128, which is why the policy prefers a 256-bit key."

	aeadHelp = "GCM and ChaCha20-Poly1305 detect tampering by themselves. Other modes, such as CBC, rely on a separate integrity check."

	weakMACHelp = "CTR and CBC modes do not detect tampering by themselves, and rely on a separate integrity algorithm (MAC). " +
		"At least one of the integrity algorithms on offer is weak."

	sha224Help = "SHA-224 is not known to be broken, but it is being phased out. The policy prefers SHA-256."

	hmacSHA1Help = "HMAC-SHA-1 is not known to be broken, but it is being phased out. The policy prefers HMAC-SHA-256."

	phasedOutHelp = "\u201cBeing phased out\u201d is said of an algorithm that is not known to be broken, but should no longer be used. The policy prefers a version with SHA-256."

	umac64Help = "UMAC-64 has a short integrity check, which is easier to forge than a long one. The policy prefers HMAC-SHA-256."

	sha1Help = "An attacker can create two different documents with the same SHA-1 hash, which means that a signature on one is also valid for the other. " +
		"SHA-1 is being phased out."

	dsaHelp = "The current NIST standard for signatures (FIPS 186-5) approves DSA only for checking old signatures, not for making new ones."
)

// The explanations of the Reason column's library messages (the phrases are
// made in subject/libraries/readiness.go). They are written for someone who
// knows what a TLS library is, but not what a crypto policy or a FIPS
// provider does to one.
const (
	cryptoPolicyHelp = "A crypto policy is a system-wide list of the algorithms that TLS and SSH libraries may use. " +
		"It is found on the Red Hat family of Linux systems (RHEL, AlmaLinux, Rocky Linux and Fedora), and is set with `update-crypto-policies`."

	notSeenHelp = "Hordwise could look into only some of the running programs, as it was not run as root or administrator. " +
		"A program it could not look into may be using this, which is why \u201cnot seen\u201d does not mean \u201cnot used\u201d. " +
		"To be safe, everything listed then counts towards the PQ readiness answer at the top of the report. Scan as root or administrator to see every process."

	supportsHelp = "\u201cSupports ML-KEM\u201d says that the library's code can do the post-quantum key establishment method ML-KEM. " +
		"It does not say that every connection uses it: whether a handshake offers ML-KEM also depends on the library's default settings, the crypto policy, and the program using the library. " +
		"Where a library supports ML-KEM but would not offer it unless asked (GnuTLS without a policy or settings file that lists it, Botan before 3.7, wolfSSL), the reason says this. " +
		"A program that carries its own TLS is judged differently, on what its connections do: see \u201coffers X25519MLKEM768\u201d."
)

// helpEntries are all the explained messages.: start, between the message and its
// explanation (popupSplit), end.
const (
	helpStart = "\uE009"
	helpEnd   = "\uE00A"
)

// addHelp marks each explained message in value, for a web page.
func addHelp(value string) string {
	explainedAtEnd := false
	for _, entry := range helpEntries {
		if !entry.everywhere() {
			continue // see addSectionHelp
		}
		if entry.atEnd {
			if explainedAtEnd {
				continue
			}
			for _, phrase := range phrases(entry) {
				if strings.Contains(value, phrase) {
					value += helpStart + popupSplit + entry.help + helpEnd // no message of its own: the cell is it
					explainedAtEnd = true
					break
				}
			}
			continue
		}
		if entry.alone {
			mark := helpStart + entry.shown + popupSplit + entry.help + helpEnd
			if value == entry.shown {
				value = mark
			}
			value = strings.ReplaceAll(value, "("+entry.shown+")", "("+mark+")")
			continue
		}
		for _, phrase := range phrases(entry) {
			value = replacePhrase(value, phrase, helpStart+entry.shown+popupSplit+entry.help+helpEnd)
		}
	}
	return value
}

// phraseAt is where a phrase is in a text, or -1. A phrase that is only the end of a
// longer word there does not count: "TLS 1.2 fallback" is not in "DTLS 1.2 fallback", nor
// "SHA-1: being phased out" in "HMAC-SHA-1: being phased out".
func phraseAt(text, phrase string) int {
	first, _ := utf8.DecodeRuneInString(phrase)
	for from := 0; ; {
		at := strings.Index(text[from:], phrase)
		if at < 0 {
			return -1
		}
		at += from
		before, _ := utf8.DecodeLastRuneInString(text[:at])
		if !unicode.IsLetter(first) || !(unicode.IsLetter(before) || before == '-') {
			return at
		}
		from = at + len(phrase)
	}
}

// replacePhrase puts mark in place of a phrase, wherever phraseAt finds it.
func replacePhrase(text, phrase, mark string) string {
	var out strings.Builder
	for {
		at := phraseAt(text, phrase)
		if at < 0 {
			return out.String() + text
		}
		out.WriteString(text[:at] + mark)
		text = text[at+len(phrase):]
	}
}

// replaceAtEnd is replacePhrase for a phrase where it ends a reason: at the end of the text,
// or before the mark that ends a reason or starts the next (helpEntry.endsReason).
func replaceAtEnd(text, phrase, mark string) string {
	var out strings.Builder
	for {
		at := phraseAt(text, phrase)
		if at < 0 {
			return out.String() + text
		}
		out.WriteString(text[:at])
		text = text[at+len(phrase):]
		if next, _ := utf8.DecodeRuneInString(text); next == ' ' || unicode.IsLetter(next) {
			out.WriteString(phrase)
		} else {
			out.WriteString(mark)
		}
	}
}

// addSectionHelp marks, in a value of a web page, the messages that are explained
// only in the section being written (helpEntry.sections and notIn).
func addSectionHelp(text *document, value string) string {
	for _, entry := range helpEntries {
		if entry.everywhere() || !entry.isFor(text.helpTitle()) {
			continue
		}
		if entry.atEnd {
			if strings.Contains(value, entry.shown) {
				value += helpStart + popupSplit + entry.help + helpEnd
			}
		} else {
			mark := helpStart + entry.shown + popupSplit + entry.help + helpEnd
			if entry.endsReason {
				value = replaceAtEnd(value, entry.shown, mark)
			} else {
				value = replacePhrase(value, entry.shown, mark)
			}
		}
	}
	return value
}

// explainBelow writes, under a table in text or Markdown, the sentence of each message
// in it that has one (inText). Each is written once in a section of the report, under
// the first table that needs it, as a section can have many tables.
func explainBelow(text *document, indent int, rows [][]string) {
	if text.html {
		return // which has the "?" buttons
	}
	for _, entry := range helpEntries {
		if entry.inText == "" || text.explained[entry.inText] || !entry.isFor(text.helpTitle()) {
			continue
		}
		looked := entry.shown
		if entry.alone {
			looked = "(" + entry.shown + ")"
		}
		if slices.ContainsFunc(rows, func(row []string) bool {
			return slices.ContainsFunc(row, func(cell string) bool {
				if entry.endsReason {
					return replaceAtEnd(cell, looked, "") != cell
				}
				return phraseAt(cell, looked) >= 0
			})
		}) {
			if text.explained == nil {
				text.explained = map[string]bool{}
			}
			text.explained[entry.inText] = true
			noteAt(text, indent, entry.inText)
		}
	}
}

// phrases are the wordings of an entry to look for: also with a capital
// first letter, as a message that starts a cell is written that way (see
// capitalReason).
func phrases(entry helpEntry) []string {
	// Once each: a phrase replaced twice would be marked inside its own mark.
	return slices.Compact([]string{entry.shown, capitalise(entry.shown)})
}

// drawHelp draws the help marks in value (from addHelp) as the message
// followed by a "?" button and its popover, and gives everything else to
// plain.
func drawHelp(value string, plain func(string) string) string {
	return drawHelpIn(value, plain, false)
}

// drawHelpIn is drawHelp that can put the message in a span of class
// "prose", which a column of paths (monospace) draws in the ordinary font:
// the message is Hordwise's own words, not a path.
func drawHelpIn(value string, plain func(string) string, prose bool) string {
	var out strings.Builder
	for {
		before, rest, found := strings.Cut(value, helpStart)
		out.WriteString(plain(before))
		if !found {
			return out.String()
		}
		inside, after, closed := strings.Cut(rest, helpEnd)
		if !closed {
			out.WriteString(plain(rest))
			return out.String()
		}
		shown, help, _ := strings.Cut(inside, popupSplit)
		if prose && shown != "" {
			out.WriteString(`<span class="prose">` + plain(shown) + `</span>`)
		} else {
			out.WriteString(plain(shown))
		}
		out.WriteString(helpHTML(oneLine(shown), oneLine(help)))
		value = after
	}
}

// helpHTML is the "?" button and the popover. The text is also the button's
// tooltip, so it shows on hover. Its id is numbered with the popups'.
func helpHTML(shown, help string) string {
	// The tooltip is plain text, so it has no code marks; the popover shows
	// them as code.
	text := html.EscapeString(strings.ReplaceAll(help, "`", ""))
	body := codeSpans(help, func(piece string) string { return markExact(piece, html.EscapeString) })
	if shown == "" {
		shown = "this message"
	}
	return fmt.Sprintf(`<button type="button" class="help" popovertarget="list-%[1]s" aria-label="Explain: %[3]s" title="%[2]s">?</button>`+
		`<div popover id="list-%[4]s" class="popup tip"><p>%[5]s</p>`+
		`<button type="button" class="close" popovertarget="list-%[4]s" popovertargetaction="hide">Close</button></div>`,
		popupHere, text, html.EscapeString(shown), popupSame, body)
}
