package output

// This file holds the sentence written under each section heading of the
// server and client reports, saying what the section covers, for a reader
// new to the subject (the host report writes its own, with explain). They
// are in one place so they read alike and are easy to change.
//
// A sentence must be true for a server and for a client alike, as both
// reports use the same section names.

import "strings"

// sectionSentences maps a heading (without any explanation in brackets)
// to the sentence written under it.
var sectionSentences = map[string]string{
	// Shared by every report.
	"COMPLIANT FINDINGS":     "This section lists everything that meets the policy. Where a reason is given, the policy accepts it but would prefer something better.",
	"NON-COMPLIANT FINDINGS": "This section lists everything that the policy does not accept, with the reason. Each is a security risk that should be assessed.",
	"NOT COVERED BY POLICY":  "This section lists the items that the policy has no rule for. They are neither compliant nor non-compliant.",
	"NOTES":                  "This section lists how the scan was done, what it does not cover, and anything else worth knowing.",
	"PROBLEMS":               "This section lists anything the scan could not do, which may leave the report incomplete.",

	// The detail sections, in the order they appear. PROTOCOL VERSIONS is not here, as
	// its sentence names the protocol (layout.VersionsSection).
	"KEY ESTABLISHMENT":           "Key establishment is how two parties agree their encryption keys. If it is not post-quantum, traffic recorded today could be decrypted by a future quantum computer. This is known as \"harvest now, decrypt later\".",
	"CIPHER SUITES":               "A cipher suite is a set of algorithms that protects a connection. In TLS 1.2 and older, it also decides how keys are established and which type of certificate key is used. In TLS 1.3, those are chosen separately.",
	"SIGNATURE SCHEMES":           "Signature schemes are the algorithms that prove a server's identity. A server can only use one that matches the key in its certificate. They play no part in encrypting the traffic: see KEY ESTABLISHMENT and CIPHER SUITES for that.",
	"CERTIFICATES":                "A certificate proves the server's identity. This section lists the certificates the server sent, and the certificate authorities above each one. Dernspur looks for the root authority in the scanning machine's trust store, as a server does not usually send it.",
	"HOST KEY ALGORITHMS":         "This section lists the signature algorithms that the server can use with its host keys to prove its identity.",
	"HOST KEYS":                   "Host keys are the server's own keys, which prove its identity to clients.",
	"PROTOCOL FEATURES SIGNALLED": "SSH servers and clients announce some optional features as extra names in their list of key establishment methods. This section lists those names.",
	"ENCRYPTION":                  "This section lists the ciphers that can encrypt the connection. Quantum computers are a much smaller threat to them than to key establishment, but 256-bit keys are preferred.",
	"KEY DERIVATION":              "A pseudorandom function (PRF) turns the secret that the two sides agreed into encryption keys.",
	"INTEGRITY":                   "This section lists the algorithms that check each message for tampering. Some ciphers do this themselves, and do not need one.",
	"AUTHENTICATION":              "Authentication is how the two sides prove who they are.",
	"PROPOSALS":                   "A proposal is a set of algorithms that the client offered. The server picks one.",
	"IKEv1 TRANSFORMS":            "A transform is a set of algorithms that the client offered for IKEv1.",
	"SERVER'S CHOICE":             "The server picked these when offered everything, which makes them its own preference.",
	"FEATURES ANNOUNCED":          "This section lists the optional IKE features announced in the exchange.",
	"VENDOR IDS":                  "This section lists the vendor IDs the client sent. They name its software or the features it supports.",
	"SECURITY TYPES":              "This section lists the ways the server offers to log in and protect the session.",
	"ORACLE NET LISTENER":         "This section shows what the Oracle Net listener on this port said, and what protects connections to it.",
	"OTHER SIGNALS":               "This section lists other things the client's first message shows about it.",
	"EXTENSIONS SENT":             "This section lists the TLS extensions in the client's first message, in the order sent.",
	"CONVERSATION BEFORE TLS":     "This section shows what the client and Dernspur said to each other before TLS started.",
	"HTTPS REQUEST":               "Dernspur can ask a web server for its home page, to see whether it sends visitors to another address or offers HTTP/3. Either may need scanning too.",
}

// sectionSentence is the sentence for a heading, or "" if it has none.
func sectionSentence(title string) string {
	name, _, _ := strings.Cut(title, " (")
	return sectionSentences[name]
}

// section starts a section of a server or client report: the heading, and
// the sentence saying what it covers.
func section(text *document, title string) {
	heading(text, title)
	if sentence := sectionSentence(title); sentence != "" {
		explain(text, sentence)
	}
}
