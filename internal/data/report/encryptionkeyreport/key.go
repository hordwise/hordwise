// Package encryptionkeyreport is the part of a machine's report about the keys that people and
// services encrypt files, messages and backups with: those of GnuPG, age and SOPS, of Windows' users
// and domains, of FreeBSD's crash dumps, of
// the disks of Macs, and of backup programs.
package encryptionkeyreport

import (
	"strconv"

	"github.com/hordwise/hordwise/internal/data/report/scalar"
)

// Key is a key that opens files, messages or backups. Its secret part is never kept, nor is any
// name or email address: a GnuPG key has those, and nothing here depends on them.
type Key struct {
	// File is the file the key is in. Line is its line, for age's files, which can hold several
	// keys; 0 for GnuPG's and Windows', which hold one.
	File string `json:"file"`
	Line int    `json:"line"`

	// Owner is whose the file is, by where it is: "user NAME" or "machine". The key
	// of a Windows domain has "domain NAME", or "domain" if the name is not known.
	Owner string `json:"owner"`

	// Program is the one whose file it is: ProgramGnuPG, ProgramAge, ProgramSOPS, ProgramBacula and so on, or a name that
	// starts with ProgramWindows.
	Program string `json:"program"`

	// Use is UseEncryption, UseBackups, UseBackupMaster, UseCrashDumps, UseSavedSecrets, UseDiskRecovery or UseDiskRecoveryOrganisation, or UseNotKnown for a key that may only sign. A key that is known to
	// do nothing but sign is not listed, as it protects no data.
	Use string `json:"use,omitempty"`

	// PublicOnly is true if the file has only the public half, as with the master key of backups,
	// whose private half is usually kept elsewhere.
	PublicOnly bool `json:"public_only"`

	// NotRead says why the kind of key is not known. Use and Algorithm are then empty.
	NotRead string `json:"not_read,omitempty"`

	// Algorithm is "RSA", "Elgamal" (both with Bits), "ECDH" (with Curve), "X25519", "X448", or
	// ML-KEM, alone or with the classical key it is used with: "ML-KEM-768+X25519".
	Algorithm string      `json:"algorithm,omitempty"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`

	// Keygrip is GnuPG's own identifier for the key, which its file is named after.
	Keygrip string `json:"keygrip,omitempty"`
}

// The programs.
const (
	ProgramGnuPG = "GnuPG"
	ProgramAge   = "age"
	ProgramSOPS  = "SOPS"

	// ProgramEyaml keeps the passwords in Puppet's settings encrypted.
	ProgramEyaml = "hiera-eyaml"

	// Those that encrypt backups.
	ProgramBacula  = "Bacula"
	ProgramBareos  = "Bareos"
	ProgramProxmox = "Proxmox Backup"
	ProgramAmanda  = "Amanda"

	// ProgramWindows starts the name for a certificate in a Windows user's Personal store, which
	// goes on with what it opens (certreport's DataUse... names): "Windows EFS".
	ProgramWindows = "Windows"

	// ProgramDPAPI is the part of Windows that encrypts the passwords and keys it saves for users.
	ProgramDPAPI = ProgramWindows + " DPAPI"

	// ProgramDumpon is the part of FreeBSD that sets up crash dumps.
	ProgramDumpon = "FreeBSD dumpon"

	// ProgramFileVault is the part of macOS that encrypts disks.
	ProgramFileVault = "macOS FileVault"
)

// What a key is used for.
const (
	UseEncryption = "encryption"
	UseNotKnown   = "not known"

	// UseBackups is a machine's own key for its backups, and UseBackupMaster one that opens them as
	// well, for when the first is lost.
	UseBackups      = "backups"
	UseBackupMaster = "backups (master key)"

	// UseCrashDumps is the key that FreeBSD encrypts copies of its memory with.
	UseCrashDumps = "crash dumps"

	// UseSavedSecrets is the key of a Windows domain, which opens the secrets that Windows has saved
	// for every user of the domain.
	UseSavedSecrets = "saved secrets (domain key)"

	// UseDiskRecovery is the key that a Mac's own recovery key is encrypted to, and
	// UseDiskRecoveryOrganisation one that opens the disks of every Mac set up with it.
	UseDiskRecovery             = "disk recovery"
	UseDiskRecoveryOrganisation = "disk recovery (organisation key)"
)

// PartKey is the name the policy's verdicts use for these keys (judgement.Item.Part), with Item
// as the item.
const PartKey = "encryption_key"

// Item is where the key is: its file, and the line if the file can hold several.
func (k Key) Item() string {
	if k.Line == 0 {
		return k.File
	}
	return k.File + ":" + strconv.Itoa(k.Line)
}
