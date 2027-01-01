package machinecerts

// Whether a certificate is post-quantum, and the certificates' entries in the
// readiness summary.
//
// Design decisions:
//
//   - A certificate's key and signature are judged separately: a
//     certificate can have an RSA key and an ML-DSA signature.
//   - A chain whose issuer is not in the machine's stores is judged as far as
//     it goes, and is never "yes".
//   - An expired certificate is listed, marked, and not judged.
//   - The answer is its own, "Certificates", and is not part of TLS or SSH.

import (
	"slices"
	"sort"
	"strings"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// postQuantum says whether the primitives of a key or signature are
// post-quantum: "yes", "no", or "" if not recognised (an algorithm the
// policy does not know, such as SLH-DSA or a composite one).
// One that the policy file does not trust is a "no".
func postQuantum(trust judgement.Trust, primitives []string) string {
	if len(primitives) == 0 {
		return ""
	}
	if trust.HasSignature(primitives) {
		return machinereport.ReadyYes
	}
	return machinereport.ReadyNo
}

// What a certificate's reason says of a key or a signature. One that the policy file
// does not trust has judgement.NotTrustedReason in place of these.
const (
	statePostQuantum   = "post-quantum"
	stateClassical     = "classical"
	stateNotRecognised = "not recognised"
)

// stateOf says it for the primitives of one key or signature.
func stateOf(trust judgement.Trust, primitives []string) string {
	switch postQuantum(trust, primitives) {
	case machinereport.ReadyYes:
		return statePostQuantum
	case machinereport.ReadyNo:
		if _, refused := trust.Refusal(primitives); refused {
			return judgement.NotTrustedReason
		}
		return stateClassical
	}
	return stateNotRecognised
}

// issuerPart is the key or the signature of one of the certificates above.
type issuerPart struct {
	name       string
	primitives []string
}

// are is "is" for one thing and "are" for several ("its issuers' keys" are several).
func are(whats []string) string {
	if len(whats) == 1 && strings.HasPrefix(whats[0], "its issuers' ") {
		return "are"
	}
	return wording.Are(len(whats))
}

// postQuantumAnswer works out a certificate's answer from its key, its
// signature and its chain (see the file's comment), and says why.
func postQuantumAnswer(trust judgement.Trust, c certreport.MachineCertificate) (answer, why string) {
	yes, no, unknown := 0, 0, 0
	// What is of each kind, for the reason. What is post-quantum is named only when
	// everything is.
	found := map[string][]string{}
	add := func(what string, primitives []string) {
		state := stateOf(trust, primitives)
		switch state {
		case statePostQuantum:
			yes++
		case stateNotRecognised:
			unknown++
		default:
			no++
		}
		if !slices.Contains(found[state], what) {
			found[state] = append(found[state], what)
		}
	}
	keyOf := func(k certinfo.PublicKeyReport) []string {
		return certinfo.KeyPrimitives(k.Algorithm, int(k.Bits), k.Curve)
	}
	add("its key", keyOf(c.PublicKey))
	if !c.SelfSigned {
		add("its signature", certinfo.CertificateSignaturePrimitives(c.SignatureAlgorithm))
	}
	// The issuers are named only if their answers differ: "its issuers' keys" says it for all.
	keys, signatures := []issuerPart{}, []issuerPart{}
	for _, link := range c.Chain {
		name := certinfo.ShortCertificateName(link.Subject, nil, link.SHA256Fingerprint)
		keys = append(keys, issuerPart{name, keyOf(link.PublicKey)})
		if !link.Root {
			signatures = append(signatures, issuerPart{name, certinfo.CertificateSignaturePrimitives(link.SignatureAlgorithm)})
		}
	}
	addIssuers := func(what string, all []issuerPart) {
		same := !slices.ContainsFunc(all, func(one issuerPart) bool { return stateOf(trust, one.primitives) != stateOf(trust, all[0].primitives) })
		for _, one := range all {
			switch {
			case len(all) == 1:
				add("its issuer's "+what, one.primitives)
			case same:
				add("its issuers' "+what+"s", one.primitives)
			default:
				add("the "+what+" of its issuer "+one.name, one.primitives)
			}
		}
	}
	addIssuers("key", keys)
	addIssuers("signature", signatures)
	parts := []string{}
	for _, state := range []string{stateClassical, judgement.NotTrustedReason, stateNotRecognised, statePostQuantum} {
		if whats := found[state]; len(whats) > 0 && (state != statePostQuantum || no+unknown == 0) {
			parts = append(parts, wording.List(whats)+" "+are(whats)+" "+state)
		}
	}
	switch {
	case yes > 0 && no == 0 && unknown == 0:
		answer = machinereport.ReadyYes
	case yes > 0:
		answer = machinereport.ReadyPartly
	case no > 0:
		answer = machinereport.ReadyNo
	default:
		answer = machinereport.ReadyUnknown
	}
	if !c.ChainComplete && !c.SelfSigned {
		parts = append(parts, "the issuer is not in the machine's stores, which means that the chain above is not known")
		if answer == machinereport.ReadyYes {
			answer = machinereport.ReadyPartly
		}
	}
	return answer, strings.Join(parts, "; ")
}

// certificateParts are the certificates' entries in the readiness summary.
// Expired ones are not counted, nor are those that only protect data.
func certificateParts(certificates []certreport.MachineCertificate) []machinereport.PQPart {
	parts := []machinereport.PQPart{}
	for _, c := range certificates {
		if c.Expired || c.OnlyProtectsData() {
			continue
		}
		part := machinereport.PQPart{Protocol: machinereport.AnswerCertificate, Item: c.SHA256Fingerprint, What: certinfo.ShortCertificateName(c.Subject, c.DNSNames, c.SHA256Fingerprint),
			Path: c.Store, In: c.Container, PostQuantum: c.PostQuantum, Why: c.Why}
		if len(c.UsedBy) > 0 {
			names, running := []string{}, map[string]bool{}
			for _, s := range c.UsedBy {
				names = append(names, s.Service)
				if s.Use != machinereport.UseNotSeen { // a service can name it in several files
					running[s.Service] = true
				}
			}
			part.Programs = slices.Compact(sortedCopy(names))
			for _, name := range part.Programs {
				if !running[name] {
					part.NotRunning = append(part.NotRunning, name)
				}
			}
			part.Use = bestUse(c.UsedBy)
		}
		parts = append(parts, part)
	}
	return parts
}

// sortedCopy returns a sorted copy of a list.
func sortedCopy(list []string) []string {
	sorted := append([]string{}, list...)
	sort.Strings(sorted)
	return sorted
}

// bestUse is the strongest use among the services: listening, then
// running, then not seen ("" if running programs were not checked).
func bestUse(services []certreport.Service) string {
	best := ""
	for _, s := range services {
		switch {
		case s.Use == machinereport.UseListening:
			return machinereport.UseListening
		case s.Use == machinereport.UseRunning:
			best = machinereport.UseRunning
		case s.Use == machinereport.UseNotSeen && best == "":
			best = machinereport.UseNotSeen
		}
	}
	return best
}
