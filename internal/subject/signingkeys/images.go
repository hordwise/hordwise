package signingkeys

// The keys that container images must be signed with: judging them, drawing them and adding
// them to the CBOM.

import (
	"fmt"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/signingreport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/layout"
)

// judgeImageKeys classifies the image-signing keys as "software-signing" keys. As for the
// package managers' keys, those that fail only for being quantum-vulnerable are counted in
// one finding, as only their publishers can replace them.
func judgeImageKeys(images *signingreport.ImageSigning, c subject.Classifier, f subject.HostFindings) {
	if images == nil {
		return
	}
	held := []heldKey{}
	for _, k := range images.Keys {
		if k.Algorithm == "" || k.Expired || k.Revoked {
			continue
		}
		text := certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
		verdict := c.ClassifyAs(subject.ProtocolTLS, useSoftwareSigning, text+" "+imageKeyItem(k),
			certinfo.KeyPrimitives(k.Algorithm, int(k.Bits), k.Curve))
		f.Judge(signingreport.PartImageKey, signingreport.ImageKeyItem(k, text), verdict)
		if verdict.FailsOnlyFor(judgement.PublisherKeyReason) {
			held = append(held, heldKey{fingerprint: k.Fingerprint, item: imageKeyItem(k), problem: "key " + text, verdict: verdict})
			continue
		}
		f.NoteAbout(imageKeyItem(k), "key "+text, verdict)
	}
	noteHeldKeys("image-signing keys", held, f)
}

// imageKeyItem names an image-signing key in the findings ("Image signing key (log of
// signatures) /etc/pki/sigstore/REKOR-signing-key").
func imageKeyItem(k signingreport.ImageKey) string {
	name := k.Name
	if name == "" && len(k.TrustedBy) > 0 {
		name = k.TrustedBy[0].File
	}
	return "Image signing key (" + k.Use + ") " + name
}

// drawImageKeys lists the image-signing keys, and says what happens to other images.
func drawImageKeys(images *signingreport.ImageSigning, v *judgement.Report, d subject.Drawing) {
	if images == nil {
		return
	}
	d.Heading("IMAGE-SIGNING KEYS")
	d.Explain("This section lists the keys that Podman, and programs that share its settings, trust to sign container images. " +
		"A future quantum computer could forge the signature of a classical key, and have this machine run an altered image. " +
		"Only the publisher of the images can replace a key with a post-quantum one. Expired and revoked keys are listed, but " +
		"not assessed.")
	rows := [][]string{{"KEY", "USED FOR", "NAME", "KEY ID", "EXPIRES", "FOUND IN", "REGISTRIES", d.VerdictColumn()}}
	for _, k := range images.Keys {
		rows = append(rows, imageKeyCells(k, v, d))
	}
	if len(rows) == 1 {
		d.Note("None were found.")
	} else {
		d.HeadedTable(2, layout.WithoutEmptyColumns(rows))
	}
	for _, policy := range images.Policies {
		for _, sentence := range imagePolicySentences(policy, images.Keys) {
			d.Note(sentence)
		}
	}
}

// imageKeyCells is the row of an image-signing key.
func imageKeyCells(k signingreport.ImageKey, v *judgement.Report, d subject.Drawing) []string {
	name := k.Name
	if k.Subkey {
		name = "signing subkey of " + name
	}
	files, registries := []string{}, []string{}
	for _, source := range k.TrustedBy {
		if !slices.Contains(files, source.File) {
			files = append(files, source.File)
		}
		for _, registry := range source.Registries {
			if source.User != "" {
				registry += " (user " + source.User + ")"
			}
			if !slices.Contains(registries, registry) {
				registries = append(registries, registry)
			}
		}
	}
	found, uses := d.LongList(fmt.Sprintf("%d places", len(files)), files), strings.Join(registries, ", ")
	if k.Algorithm == "" {
		return []string{"not known", k.Use, name, "", "", found, uses, d.NotAssessed(k.NotRead)}
	}

	key := certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
	verdict := signingVerdict(d, v.Of(signingreport.PartImageKey, signingreport.ImageKeyItem(k, key)))
	id, expires := "", ""
	if k.Name != "" { // a Sigstore key has no name, no end date and no ID that its publisher uses
		id, expires = shortFingerprint(k.Fingerprint), "never"
	}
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
	return []string{key, k.Use, name, id, expires, found, uses, verdict}
}

// imagePolicySentences says what a policy does with the images that it has no key for.
func imagePolicySentences(p signingreport.ImagePolicy, keys []signingreport.ImageKey) []string {
	settings := "The settings in " + p.File
	if p.User != "" {
		settings = "The user " + p.User + "'s own settings, in " + p.File + ","
	}
	if p.NotRead != "" {
		return []string{settings + " could not be read (" + p.NotRead + ")."}
	}

	// "Other" is right only if the policy names a registry.
	which := "every registry"
	if len(p.UnsignedRegistries) > 0 || len(p.RefusedRegistries) > 0 || slices.ContainsFunc(keys, func(k signingreport.ImageKey) bool {
		return slices.ContainsFunc(k.TrustedBy, func(s signingreport.ImageKeySource) bool {
			return s.Policy == p.File && slices.ContainsFunc(s.Registries, func(r string) bool { return r != signingreport.OtherRegistries })
		})
	}) {
		which = "every other registry"
	}
	sentences := []string{}
	switch p.OtherRegistries {
	case signingreport.ImagesUnsigned:
		sentences = append(sentences, settings+" accept images from "+which+" without checking for a signature.")
	case signingreport.ImagesRefused:
		sentences = append(sentences, settings+" refuse images from "+which+".")
	}
	// A registry that is named, but treated as the others are, needs no sentence of its own.
	if len(p.UnsignedRegistries) > 0 && p.OtherRegistries != signingreport.ImagesUnsigned {
		sentences = append(sentences, settings+" accept images from "+strings.Join(p.UnsignedRegistries, ", ")+" without checking for a signature.")
	}
	if len(p.RefusedRegistries) > 0 && p.OtherRegistries != signingreport.ImagesRefused {
		sentences = append(sentences, settings+" refuse images from "+strings.Join(p.RefusedRegistries, ", ")+".")
	}
	return sentences
}

// addImageKeys adds the image-signing keys, each as a public key or a certificate, and says on
// the machine what each is for.
func addImageKeys(images *signingreport.ImageSigning, b subject.CBOM) {
	if images == nil {
		return
	}
	for _, p := range images.Policies {
		text := p.File
		if p.User != "" {
			text += " (user " + p.User + ")"
		}
		if p.NotRead != "" {
			text += ": not read: " + p.NotRead
		} else {
			text += ": images from other registries: " + p.OtherRegistries
		}
		for _, list := range []struct {
			title      string
			registries []string
		}{{"accepted unsigned from", p.UnsignedRegistries}, {"refused from", p.RefusedRegistries}} {
			if len(list.registries) > 0 {
				text += "; " + list.title + " " + strings.Join(list.registries, ", ")
			}
		}
		b.AddMachineProperty(subject.Property{Name: "hordwise:image-signing-policy", Value: text})
	}
	for _, k := range images.Keys {
		places, locations := []string{}, []subject.Location{}
		for _, source := range k.TrustedBy {
			if strings.HasPrefix(source.File, "/") { // a key written in a policy is named in words
				locations = append(locations, subject.Location{Path: source.File})
			}
			place := source.File + " (for " + strings.Join(source.Registries, ", ")
			if source.User != "" {
				place += ", user " + source.User
			}
			places = append(places, place+")")
		}
		text := k.Use + ": key in " + strings.Join(places, "; ")
		if k.Algorithm != "" {
			text = addImageKey(k, locations, b) + ": " + text
		}
		switch {
		case k.Revoked:
			text += "; revoked"
		case k.Expired:
			text += "; expired"
		case k.NotRead != "":
			text += "; kind of key not known: " + k.NotRead
		}
		b.AddMachineProperty(subject.Property{Name: "hordwise:image-signing-key", Value: text})
	}
}

// addImageKey adds the component of one key, and gives its reference.
func addImageKey(k signingreport.ImageKey, locations []subject.Location, b subject.CBOM) string {
	if k.Certificate != nil {
		return b.AddCertificate(subject.CertificateComponent{
			Subject: k.Name, Issuer: k.Certificate.Issuer,
			NotBefore: k.Certificate.NotBefore, NotAfter: k.Expires, SerialNumber: k.Certificate.SerialNumber,
			Key:                certinfo.PublicKeyReport{Algorithm: k.Algorithm, Bits: k.Bits, Curve: k.Curve},
			SignatureAlgorithm: k.Certificate.SignatureAlgorithm, Fingerprint: k.Fingerprint, Locations: locations,
		})
	}
	name := k.Name
	if name == "" && len(k.TrustedBy) > 0 {
		name = k.TrustedBy[0].File
	}
	if k.Subkey {
		name = "signing subkey of " + name
	}
	return b.AddPublicKey(subject.KeyComponent{
		Ref: "image-signing-key:" + k.Fingerprint, Name: name, ID: k.Fingerprint,
		Algorithm: k.Algorithm, Bits: int(k.Bits), Curve: k.Curve, Expires: k.Expires, Locations: locations,
	})
}
