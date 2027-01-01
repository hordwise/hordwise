package disk

// This file answers "data at rest": is any volume unlocked by a method that
// uses public-key cryptography that a quantum computer could break? One that also
// needs a post-quantum algorithm (Clevis's "tang-pqc") is no such method.
//
// It is answered separately from TLS and SSH, and does not affect them.

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/diskreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// addNew adds a text to a list that does not have it yet: a volume can have two
// unlock methods of one kind (two Tang servers).
func addNew(list []string, text string) []string {
	if slices.Contains(list, text) {
		return list
	}
	return append(list, text)
}

// diskParts are the "data at rest" parts of the readiness summary. trust is the policy
// file's say in which algorithms count.
func diskParts(d *diskreport.Encryption, trust judgement.Trust) []machinereport.PQPart {
	parts := []machinereport.PQPart{}
	for _, v := range d.Volumes {
		part := machinereport.PQPart{Protocol: machinereport.AnswerDisk, Name: v.Format, What: v.Format + " volume", Path: v.Device, PostQuantum: machinereport.ReadyYes}
		if v.MappedAs != "" {
			part.What += " " + v.MappedAs
		}
		exposed, unknown, postQuantum := []string{}, []string{}, []string{} // the methods
		trusted, refused := []string{}, []string{}                          // the algorithms of postQuantum
		for _, method := range v.Unlock {
			switch method.PublicKey {
			case scalar.Yes:
				if _, not := trust.Refusal(method.Primitives); not {
					postQuantum, refused = addNew(postQuantum, method.Type), append(refused, method.Primitives...)
				} else if trust.HasKEM(method.Primitives) {
					postQuantum, trusted = addNew(postQuantum, method.Type), append(trusted, method.Primitives...)
				} else {
					exposed = addNew(exposed, method.Type)
				}
			case scalar.Unknown:
				unknown = addNew(unknown, method.Detail)
			}
		}
		switch {
		case v.Unprotected:
			part.NotReady("protection is switched off, which leaves the key on the disk for anyone to read")
		case slices.Contains(v.Primitives, "NULL-cipher"):
			part.NotReady("its cipher is `NULL`, which encrypts nothing")
		case v.Unread != "":
			part.NotKnown(v.Unread)
		case len(exposed) > 0:
			part.NotReady("can be unlocked using public-key cryptography: " + strings.Join(exposed, ", "))
		case len(unknown) > 0:
			part.NotKnown(strings.Join(unknown, "; "))
		case len(postQuantum) > 0:
			part.Why = "every unlock method that uses public-key cryptography is post-quantum: " + strings.Join(postQuantum, ", ")
		default:
			part.Why = "no unlock method uses public-key cryptography"
		}
		// Any one method opens the volume. One that the policy file does not trust is therefore
		// enough to decide the answer, whatever the others use (see PQPart.ApplyTrust).
		if part.RestsOn = trusted; len(refused) > 0 {
			part.RestsOn = refused
		}
		parts = append(parts, part)
	}
	if d.NotChecked != "" {
		parts = append(parts, machinereport.PQPart{Protocol: machinereport.AnswerDisk, What: "encrypted volumes", PostQuantum: machinereport.ReadyUnknown, Why: d.NotChecked})
	}
	if d.DisksNotReadable > 0 {
		parts = append(parts, machinereport.PQPart{Protocol: machinereport.AnswerDisk, What: wording.Count(d.DisksNotReadable, "disk") + " not readable",
			PostQuantum: machinereport.ReadyUnknown, Why: "run as root to look for encrypted volumes that are not open"})
	}
	return parts
}
