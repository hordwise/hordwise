package vncreport

import (
	"fmt"
	"slices"
)

// The table of VNC security types: the numbers a server sends, what each is
// called and its building blocks. The scanner (scan/protocols/vnc) reads the numbers
// from the server and uses DescribeType and DescribeSubtype to report them;
// the policy uses AllAlgorithmNames to check a policy file's names.

// Security type numbers (IANA "RFB security types").
const (
	TypeNone        byte = 1
	TypePassword    byte = 2
	TypeRSAAES      byte = 5
	TypeRSAAESne    byte = 6
	TypeTight       byte = 16
	TypeTLS         byte = 18
	TypeVeNCrypt    byte = 19
	TypeApple       byte = 30
	TypeAppleWatch  byte = 31
	TypeAppleAsk    byte = 32
	TypeAppleRSA    byte = 33
	TypeAppleKey    byte = 34
	TypeAppleTicket byte = 35
	TypeAppleSRP    byte = 36
	TypeRSAAES256   byte = 129
	TypeRSAAES256ne byte = 130
)

// Marks for what a type lacks, kept beside its building blocks. "VNC-no-encryption" means
// the session (screen and keyboard) travels unprotected; "VNC-no-password" that anyone may
// connect. They are facts, and are not judged: encryption is an extra in VNC, and whether to
// use it is a matter of security in general, not of which cryptography is used. They still
// count in the answer about key establishment (subject.Tally).
const (
	noEncryption = "VNC-no-encryption"
	noPassword   = "VNC-no-password"
)

type typeInfo struct {
	name       string
	primitives []string
}

// securityTypes are the types by number. The building blocks of a type that protects only the
// login are those of the login:
//
//   - VNC password: the password is the key that encrypts a challenge with DES (RFC 6143, 7.2.2).
//   - Apple Diffie-Hellman: the name and password are encrypted with AES-128, whose key is the
//     MD5 of the shared secret.
//   - MS-Logon II: the same with DES, and a 64-bit group.
//   - Apple's two types that ask the Mac's user for permission: as Apple Diffie-Hellman, but the Mac
//     ignores the password.
//   - Apple RSA: the viewer encrypts the login with the Mac's own RSA key. What is inside may be SRP.
//   - Apple SRP: a Diffie-Hellman exchange that the password is part of (RFC 5054), with SHA-512.
//
// Apple publishes none of this: it is as other viewers' authors measured it, and as macOS 26 answers.
// Its Kerberos type, and the one for a key that both sides have already, agree their encryption in a
// way that is not visible here. After any of Apple's logins the session is encrypted only if the
// viewer asks (see AppleSessionNote), which is why they are marked as having no encryption.
//
// How the other UltraVNC logins and Tight's own protect a password is not known here. A VNC
// password sent inside TLS (X509Vnc, TLSVnc) is not listed, as TLS already protects it.
var securityTypes = map[byte]typeInfo{
	TypeNone:        {"None", []string{noPassword, noEncryption}},
	TypePassword:    {"VNC password", []string{"DES", noEncryption}},
	TypeRSAAES:      {"RSA-AES", []string{"RSA-key-transport", "AES-128", "SHA-1"}},
	TypeRSAAESne:    {"RSA-AES, login only", []string{"RSA-key-transport", "SHA-1", noEncryption}},
	TypeTight:       {"Tight", []string{noEncryption}},
	TypeTLS:         {"TLS (anonymous)", []string{"anonymous"}},
	TypeVeNCrypt:    {"VeNCrypt", nil},
	TypeApple:       {"Apple Diffie-Hellman", []string{"DHE", "MD5", "AES-128", noEncryption}},
	TypeAppleWatch:  {"Apple Diffie-Hellman, asks to observe", []string{"DHE", "MD5", "AES-128", noEncryption}},
	TypeAppleAsk:    {"Apple Diffie-Hellman, asks to control", []string{"DHE", "MD5", "AES-128", noEncryption}},
	TypeAppleRSA:    {"Apple RSA", []string{"RSA-key-transport", noEncryption}},
	TypeAppleKey:    {"Apple shared key", []string{noEncryption}},
	TypeAppleTicket: {"Apple Kerberos", []string{noEncryption}},
	TypeAppleSRP:    {"Apple SRP", []string{"DHE", "SHA-512", noEncryption}},
	TypeRSAAES256:   {"RSA-AES-256", []string{"RSA-key-transport", "AES-256", "SHA-256"}},
	TypeRSAAES256ne: {"RSA-AES-256, login only", []string{"RSA-key-transport", "SHA-256", noEncryption}},

	// UltraVNC's own numbers (from its rfbproto.h). Its logins protect at
	// most the password, not the session. Types with no building blocks are
	// not classified: the "SecureVNC" plugin does encrypt, but how is not
	// visible here, and 116 and 117 are only markers saying what the server
	// supports, not ways of logging in.
	17:  {"UltraVNC", []string{noEncryption}},
	112: {"UltraVNC MS-Logon", []string{noEncryption}},
	113: {"UltraVNC MS-Logon II", []string{"DHE", "DES", noEncryption}},
	114: {"UltraVNC SecureVNC plugin", nil},
	115: {"UltraVNC SecureVNC plugin", nil},
	116: {"UltraVNC marker, not a login method", nil},
	117: {"UltraVNC marker, not a login method", nil},
	118: {"UltraVNC MS-Logon III", []string{noEncryption}},
	119: {"UltraVNC MS-Logon IV", []string{noEncryption}},
}

// VeNCrypt subtypes. Those with a certificate are judged by the TLS scan, so
// they have no building blocks of their own.
var veNCryptTypes = map[uint32]typeInfo{
	256: {"VeNCrypt Plain", []string{noEncryption}},
	257: {"VeNCrypt TLSNone", []string{"anonymous", noPassword}},
	258: {"VeNCrypt TLSVnc", []string{"anonymous"}},
	259: {"VeNCrypt TLSPlain", []string{"anonymous"}},
	260: {"VeNCrypt X509None", []string{noPassword}},
	261: {"VeNCrypt X509Vnc", nil},
	262: {"VeNCrypt X509Plain", nil},
}

// The VeNCrypt subtypes with a certificate, and those with anonymous TLS,
// each strongest first.
var (
	CertificateSubtypes = []uint32{262, 261, 260}
	AnonymousSubtypes   = []uint32{259, 258, 257}
)

// DescribeType reports a security type by its number.
func DescribeType(number byte) TypeReport {
	info, known := securityTypes[number]
	if !known {
		info.name = fmt.Sprintf("unknown type %d", number)
	}
	return TypeReport{ID: int(number), Name: info.name, Primitives: info.primitives}
}

// DescribeSubtype reports a VeNCrypt subtype by its number.
func DescribeSubtype(number uint32) TypeReport {
	info, known := veNCryptTypes[number]
	if !known {
		info.name = fmt.Sprintf("unknown VeNCrypt subtype %d", number)
	}
	return TypeReport{ID: int(number), Name: info.name, Primitives: info.primitives, Subtype: true}
}

// Cryptography is the type's building blocks without the marks for what it lacks: what there is
// to judge, if anything.
func (t TypeReport) Cryptography() []string {
	return slices.DeleteFunc(slices.Clone(t.Primitives), func(p string) bool { return p == noEncryption || p == noPassword })
}

// Plain says whether a type is known to use no cryptography at all, not even for its login.
func (t TypeReport) Plain() bool {
	if t.Subtype {
		return t.ID == 256 // VeNCrypt Plain
	}
	return t.ID == int(TypeNone)
}

// AllPrimitives lists every building block this scanner can report, apart
// from key sizes. The tests use it to check the built-in policy covers them.
func AllPrimitives() []string {
	return []string{"RSA-key-transport", "anonymous", "AES-128", "AES-256", "SHA-1", "SHA-256", "SHA-512", "DES", "DHE", "MD5"}
}

// AllAlgorithmNames lists the names of the security types the tables above
// know. A policy file's "algorithms" rules are matched against them, so the
// policy package uses the list to catch a misspelt one.
func AllAlgorithmNames() []string {
	names := []string{}
	for _, info := range securityTypes {
		names = append(names, info.name)
	}
	for _, info := range veNCryptTypes {
		names = append(names, info.name)
	}
	return names
}
