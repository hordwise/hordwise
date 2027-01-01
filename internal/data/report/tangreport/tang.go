// Package tangreport is the part of a machine's report about its Tang server, which lets
// other machines unlock their encrypted disks over the network.
package tangreport

import "github.com/hordwise/hordwise/internal/data/report/scalar"

// Server is the Tang server of a machine, running or not: its keys open disks either way.
type Server struct {
	// Program is the server's program; empty if only its keys were found.
	Program string `json:"program,omitempty"`
	// Folder is where its keys are.
	Folder string `json:"folder"`
	// NotRead says why the folder could not be read.
	NotRead string `json:"not_read,omitempty"`

	// Use says whether it was in use during the scan, and if not, whether the machine starts
	// it by itself (machinereport's Use constants); empty if that is not known. Ports are the
	// ports it listens on.
	Use   string `json:"use,omitempty"`
	Ports []int  `json:"ports"`

	Keys []Key `json:"keys"`
}

// Key is one of the server's keys. Its file holds the secret part too, which is never kept.
type Key struct {
	File string `json:"file"`
	// Purpose is PurposeExchange or PurposeSigning; empty if NotRead says why it is not known.
	Purpose string `json:"purpose,omitempty"`
	NotRead string `json:"not_read,omitempty"`

	// Algorithm is "ECDH", "ECDSA" (both with Curve) or "ML-KEM-768" and so on.
	Algorithm string      `json:"algorithm,omitempty"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`

	// Thumbprint is what Tang and Clevis call the key by: the SHA-256 of its public part, as
	// RFC 7638 has it, in base64url.
	Thumbprint string `json:"thumbprint,omitempty"`

	// Replaced is set for a key that is no longer given to new disks. Tang hides it, and
	// still unlocks the disks that use it.
	Replaced bool `json:"replaced"`
}

// What a key is for.
const (
	// PurposeExchange is the key that a disk is unlocked with.
	PurposeExchange = "exchange"
	// PurposeSigning is the key that the server signs its other keys with.
	PurposeSigning = "signing"
)

// PartKey is the name the policy's verdicts use for these keys (judgement.Item.Part). The item
// is the key's file.
const PartKey = "tang_key"
