// Package certreport is the part of a machine's report about the certificates
// and private keys it holds: those it uses itself, and those found in files
// and in Windows' other stores. A key is only ever described by its public
// part.
package certreport

import (
	"slices"
	"time"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
)

// MachineCertificate is one certificate the machine holds for its own use.
type MachineCertificate struct {
	// Store says where it was found (a registry store), and Owner whose it
	// is: "machine", or "user" and the account's SID.
	Store string `json:"store"`
	Owner string `json:"owner"`

	// Container names the running container it is in ("Docker container
	// web"), if it is not the machine's own; Store is then a path inside
	// the container.
	Container string `json:"container,omitempty"`

	Subject      string   `json:"subject"`
	Issuer       string   `json:"issuer"`
	FriendlyName string   `json:"friendly_name,omitempty"`
	Uses         []string `json:"uses"`
	// DataUses lists the data that the certificate says its key opens (the DataUse... names).
	// Uses has the same purposes in words, and the others.
	DataUses          []string  `json:"data_uses,omitempty"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	Expired           bool      `json:"expired"`
	SelfSigned        bool      `json:"self_signed"`
	SHA256Fingerprint string    `json:"sha256_fingerprint"`
	SHA1Thumbprint    string    `json:"sha1_thumbprint"`

	// SerialNumber (hexadecimal), the DNS names, the key identifiers (hex)
	// and Details (everything else the certificate says, the whole
	// certificate included; see certinfo.CertificateDetails), as for a
	// server's certificate. JSON and CBOM only.
	SerialNumber   string                      `json:"serial_number"`
	DNSNames       []string                    `json:"dns_names"`
	SubjectKeyID   string                      `json:"subject_key_id,omitempty"`
	AuthorityKeyID string                      `json:"authority_key_id,omitempty"`
	Details        certinfo.CertificateDetails `json:"details"`

	// PublicKey and the signature are classified separately. A
	// self-signed certificate's signature is not classified: nothing
	// relies on it.
	PublicKey          certinfo.PublicKeyReport  `json:"public_key"`
	SignatureAlgorithm string                    `json:"signature_algorithm"`
	IssuerKey          *certinfo.PublicKeyReport `json:"issuer_key"`

	// Chain is the issuers above it found in the machine's stores, nearest
	// first, up to a root. ChainComplete says the last one is a root.
	Chain         []Link `json:"chain"`
	ChainComplete bool   `json:"chain_complete"`

	// KeyLocation says where the private key is (the certificates
	// package's Key... words) and KeyProvider names the key store.
	KeyLocation string `json:"private_key"`
	KeyProvider string `json:"key_provider,omitempty"`

	// UsedBy lists the services whose configuration names this
	// certificate (Linux and FreeBSD), and whether each was running.
	UsedBy []Service `json:"used_by"`

	// PostQuantum is ReadyYes, ReadyPartly, ReadyNo or ReadyUnknown for
	// the key, the signature and the chain together; Why says what it is
	// made of. Both are worked out from the fields above, and records
	// leave them out (Report.Facts).
	PostQuantum string `json:"-"`
	Why         string `json:"-"`
}

// KeyInFile is the KeyLocation of a private key in a file: KeyProvider is then its path.
const KeyInFile = "key file"

// The KeyLocations of a private key that Windows holds, where KeyProvider is the name of
// its key storage provider. There is no path to give: what Windows keeps on disk is its own
// affair, and a key in a TPM or smart card is not on the disk at all.
const (
	KeyInSoftware      = "software key store"
	KeyInTPM           = "TPM"
	KeyInSmartCard     = "smart card"
	KeyInOtherProvider = "other provider"
)

// KeyHeldByWindows says whether a KeyLocation is one of those. Any other, but for KeyInFile,
// says why no private key is known.
func KeyHeldByWindows(location string) bool {
	switch location {
	case KeyInSoftware, KeyInTPM, KeyInSmartCard, KeyInOtherProvider:
		return true
	}
	return false
}

// Service is a service configured to use a certificate.
type Service struct {
	Service string `json:"service"` // "nginx"
	Config  string `json:"config"`  // the configuration file that names the certificate

	// Host is the host name the service uses the certificate for, where it
	// says (a Windows SNI binding); "" if it answers to any name.
	Host string `json:"host,omitempty"`

	// Note is a sentence about how the service comes to use the certificate, where
	// that is not plain ("No certificate is chosen, which means ...").
	Note string `json:"note,omitempty"`

	// Use says whether the service was running when the scan was made
	// (UseListening, UseRunning, UseNotSeen), and Ports the ports it
	// listens on for other machines. "" if running programs were not
	// checked.
	Use   string `json:"use,omitempty"`
	Ports []int  `json:"ports"`
	// UDP is true if those are UDP ports.
	UDP bool `json:"udp"`
}

// Link is one issuer above a machine certificate.
type Link struct {
	Subject            string                   `json:"subject"`
	SHA256Fingerprint  string                   `json:"sha256_fingerprint"`
	Root               bool                     `json:"root"`
	PublicKey          certinfo.PublicKeyReport `json:"public_key"`
	SignatureAlgorithm string                   `json:"signature_algorithm"`

	// The rest of the certificate, as for MachineCertificate. JSON and
	// CBOM only.
	Issuer         string                      `json:"issuer"`
	SerialNumber   string                      `json:"serial_number"`
	NotBefore      time.Time                   `json:"not_before"`
	NotAfter       time.Time                   `json:"not_after"`
	SubjectKeyID   string                      `json:"subject_key_id,omitempty"`
	AuthorityKeyID string                      `json:"authority_key_id,omitempty"`
	Details        certinfo.CertificateDetails `json:"details"`
}

// CertificateFile is one certificate found in a file, or a file whose
// certificates could not be read (NotRead says why).
type CertificateFile struct {
	// Path is the file, or for a Windows store its registry key.
	Path  string `json:"path"`
	Owner string `json:"owner"` // "machine", or "user NAME" for a home folder

	// Format is "PEM", "DER", "PKCS #12", "JKS", "JCEKS", or "Windows
	// certificate store" (storecerts.go). Store is then the store's name
	// as Windows gives it, and FriendlyName the certificate's.
	Format       string `json:"format"`
	Store        string `json:"store,omitempty"`
	FriendlyName string `json:"friendly_name,omitempty"`
	NotRead      string `json:"not_read,omitempty"`

	// Copies are the other files with exactly the same contents. They are given only
	// for a certificate that could not be read.
	Copies []string `json:"copies,omitempty"`

	// From says what put the certificate in a Windows store, if not the
	// machine itself: "group policy", "Active Directory" or "service NAME".
	// Thumbprint is Windows' name for one that could not be read.
	From       string `json:"from,omitempty"`
	Thumbprint string `json:"thumbprint,omitempty"`

	Subject           string    `json:"subject,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	NotBefore         time.Time `json:"not_before,omitzero"`
	NotAfter          time.Time `json:"not_after,omitzero"`
	Expired           bool      `json:"expired"`
	SelfSigned        bool      `json:"self_signed"`
	CA                bool      `json:"ca"`
	SHA256Fingerprint string    `json:"sha256_fingerprint,omitempty"`
	SerialNumber      string    `json:"serial_number,omitempty"`

	// DataUses lists the data that the certificate, or a backup program that uses it, says its key
	// opens (the DataUse... names):
	// "EFS". Somebody who encrypts a file with EFS has a copy of their
	// certificate in the machine's Trusted People store.
	DataUses []string `json:"data_uses,omitempty"`

	// PublicKey and the signature are classified as for the machine's
	// certificates; a self-signed certificate's signature is not.
	PublicKey          *certinfo.PublicKeyReport `json:"public_key"`
	SignatureAlgorithm string                    `json:"signature_algorithm,omitempty"`

	// PrivateKey says where its private key is, if known: "in the same
	// file", "in the keystore" or the path of the key file next to it; in a
	// Windows store, the key store as for the machine's certificates.
	PrivateKey string `json:"private_key,omitempty"`

	// KeyLocation and KeyProvider say the same as a machine certificate's (KeyInFile with a path, or
	// one of Windows' places with its provider). They are set only where the key is known to be this
	// certificate's: PrivateKey is the same for every certificate in a file.
	KeyLocation string `json:"private_key_location,omitempty"`
	KeyProvider string `json:"key_provider,omitempty"`
}

// KeyFile is one private key file, described from its public part only.
type KeyFile struct {
	Path  string `json:"path"`
	Owner string `json:"owner"`

	// Format: "PKCS #8", "PKCS #1", "SEC1", "OpenSSL DSA", "OpenSSH",
	// "PuTTY", "Dropbear", "PEM (OpenSSL's older encrypted form)", or "SSH" for a key
	// described from its .pub file (DescribedFrom).
	Format string `json:"format"`

	// Algorithm ("RSA", "ECDSA", "Ed25519", "ML-DSA-65"...) with Bits and
	// Curve; "" when only the secret would tell (encrypted PKCS #8).
	Algorithm         string      `json:"algorithm,omitempty"`
	Bits              scalar.Bits `json:"bits"`
	Curve             string      `json:"curve,omitempty"`
	SSHType           string      `json:"ssh_type,omitempty"`
	SHA256Fingerprint string      `json:"sha256_fingerprint,omitempty"`

	// Encrypted says whether a password protects the key; null when the key
	// file itself was not opened.
	Encrypted     scalar.Tri `json:"encrypted"`
	DescribedFrom string     `json:"described_from,omitempty"`
}

// FilesLeftOut counts the certificate and key files left out for one
// reason.
type FilesLeftOut struct {
	Reason string `json:"reason"`
	Files  int    `json:"files"`
}

// KeyPart is the part a chain link's key is judged in: a root's or an
// intermediate's.
func (link Link) KeyPart() string {
	if link.Root {
		return PartChainRootKey
	}
	return PartChainIntermediateKey
}

// StoreLeftOut counts the store certificates left out for one reason.
type StoreLeftOut struct {
	Reason       string `json:"reason"`
	Certificates int    `json:"certificates"`
}

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	PartMachineKey           = "machine_certificate_key"
	PartMachineSignature     = "machine_certificate_signature"
	PartChainRootKey         = "machine_chain_root_key"
	PartChainIntermediateKey = "machine_chain_intermediate_key"
	PartChainIntermediateSig = "machine_chain_intermediate_signature"
	PartCertificateFileKey   = "certificate_file_key"
	PartCertificateFileSig   = "certificate_file_signature"
	PartKeyFile              = "key_file" // KeyFileItem
)

// Windows' stores of certificates whose keys protect data: each can open disks or files that
// were encrypted for it. They are named here as the scan and the verdicts both go by the names.
const (
	StoreEFSRecovery       = "Encrypting File System recovery agents"
	StoreBitLockerRecovery = "BitLocker Drive Encryption recovery agents"
	StoreNetworkUnlock     = "BitLocker Network Unlock"
)

// StoreShieldedVM is the store of Hyper-V's own certificates. One protects data and one signs: the
// certificate's DataUses says which (DataUseVirtualTPM).
const StoreShieldedVM = "Shielded VM Local Certificates"

// StoreProtectsData says whether the certificates of a Windows store protect data. What one
// protects can be copied today and opened later, while a key that only proves who somebody is
// (the other stores) is at risk once a quantum computer exists.
func StoreProtectsData(store string) bool {
	return store == StoreEFSRecovery || store == StoreBitLockerRecovery || store == StoreNetworkUnlock
}

// What a certificate's key opens, for CertificateFile.DataUses and the keys of Windows' users
// (encryptionkeyreport).
const (
	DataUseEFS               = "EFS"
	DataUseEFSRecovery       = "EFS recovery"
	DataUseBitLocker         = "BitLocker"
	DataUseBitLockerRecovery = "BitLocker recovery"
	DataUseEmail             = "email (S/MIME)"
	DataUseDocuments         = "document (CMS)"

	// DataUseKeyRecovery is the purpose that Windows calls "Key Recovery". Certificates for the
	// Always Encrypted columns of SQL Server are made with it, and little else is.
	DataUseKeyRecovery = "key recovery (Always Encrypted)"

	// DataUseRecoveryAgent is that of a key recovery agent: a Windows certificate authority
	// encrypts its copies of users' private keys to the agents' certificates.
	DataUseRecoveryAgent = "key recovery agent"

	// DataUseBackups is said by a backup program's settings, and not by the certificate.
	DataUseBackups = "backups"

	// DataUseEyaml is said by the name of a copy of the certificate, or by hiera-eyaml's settings.
	DataUseEyaml = "Puppet's secrets (hiera-eyaml)"

	// DataUseVirtualTPM is said by the store that the certificate is in, and its name.
	DataUseVirtualTPM = "Hyper-V virtual TPM"
)

// UseIKEIntermediate is a purpose, as named in MachineCertificate.Uses. Certificates for Always
// Encrypted have it beside "key recovery", and it then says nothing about IPsec.
const UseIKEIntermediate = "IPsec IKE intermediate"

// ProtectsData says whether the key opens disks, files or messages: the certificate says so, or
// a backup program's settings, or the Windows store that it is in.
func (c CertificateFile) ProtectsData() bool {
	return StoreProtectsData(c.Store) || len(c.DataUses) > 0
}

// ProtectsData says whether the certificate says that its key opens disks, files or messages.
func (c MachineCertificate) ProtectsData() bool { return len(c.DataUses) > 0 }

// OnlyProtectsData says whether that is all it is for. It then proves nothing about the machine,
// and has no part in the machine's answer about certificates.
func (c MachineCertificate) OnlyProtectsData() bool {
	others := len(c.Uses) - len(c.DataUses)
	if slices.Contains(c.DataUses, DataUseKeyRecovery) && slices.Contains(c.Uses, UseIKEIntermediate) {
		others--
	}
	return c.ProtectsData() && others == 0
}

// CertificateFileKeyItem is the key of such a certificate, as judged: its fingerprint, and
// whether it protects data, as Windows can have one certificate in several stores.
func CertificateFileKeyItem(c CertificateFile) string {
	if c.ProtectsData() {
		return c.SHA256Fingerprint + " (protects data)"
	}
	return c.SHA256Fingerprint
}

// CertificateFileItem names a certificate found in a file in the findings
// ("Certificate file /etc/app/server.crt (www.example.com)"); the host
// report shows these in their own section (output/host.go).
func CertificateFileItem(c CertificateFile) string {
	if c.Store != "" {
		from := ""
		if c.From != "" {
			from = ", from " + c.From
		}
		return "Certificate in Windows store " + c.Store + from + " (" + certinfo.ShortCertificateName(c.Subject, nil, c.SHA256Fingerprint) + ")"
	}
	return "Certificate file " + c.Path + " (" + certinfo.ShortCertificateName(c.Subject, nil, c.SHA256Fingerprint) + ")"
}

// KeyFileName names a private key file in the findings.
func KeyFileName(k KeyFile) string {
	return "Private key file " + k.Path
}

// KeyFileItem is a private key in a file, as judged: the path and the key.
func KeyFileItem(path, key string) string { return path + ": " + key }
