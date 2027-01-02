package judgement

// The words of the summary lines. They are fixed: programs that read the
// JSON report compare them, and so does the code that sorts, counts and
// colours reports. "PQ" is post-quantum, and "classical" everything older.
const (
	// Key exchange, of one server or client. The question is whether a client
	// that prefers post-quantum gets it. If it does not, traffic recorded
	// today can be decrypted once there is a quantum computer ("harvest now,
	// decrypt later").
	NoPQ               = "No PQ"
	EncryptionOptional = "Encryption optional" // PQ is there, but so is a way in with no encryption
	ClassicalPreferred = "Classical preferred" // PQ is there, but classical is chosen first
	PQWithFallback     = "PQ with fallback"    // all that is accepted besides PQ is classical encryption, for those without PQ
	PQOnly             = "PQ only"

	// Key exchange, of a machine or a container image, which holds many
	// programs. It is not "PQ only" when all of them can do post-quantum:
	// that does not say that they refuse the rest.
	PQInSome = "PQ in some software"
	PQInAll  = "PQ in all software"

	// Certificates and host keys: what an end proves who it is with.
	ProofPostQuantum = "PQ"
	ProofBoth        = "PQ with fallback" // one end that has both kinds
	ProofSome        = "PQ in some"       // a machine: some of its certificates
	ProofClassical   = "Classical"
	ProofNotChecked  = "Not checked"
	ProofNoneFound   = "None found"

	// ProofNotUsed is for a list of many reports: see Summary.Proof.
	ProofNotUsed = "Not used"

	// PQ readiness: the two together, under the policy.
	KeyEstablishmentNotReady = "Key establishment not ready"
	CertificateNotReady      = "Authentication not ready"
	Ready                    = "Ready"

	// Unknown can be the state of any of the three.
	Unknown = "Unknown"

	// NoneFound can be too, for a machine or a container image: the scan looked, and
	// found no software that the answer is about. It is ProofNoneFound's word.
	NoneFound = ProofNoneFound

	// NotApplicable can be that of the key establishment and of the two together, for one
	// server whose protocol has no public-key cryptography to replace (SMB).
	NotApplicable = "Not applicable"
)

// The names of the second and the last summary line, Summary.Certificate and
// Summary.Status, in every report. Authentication is the usual partner of key
// establishment, and one word for certificates, host keys and login keys. The
// code and the JSON fields say "certificate", as they say "key exchange".
const (
	AuthenticationLabel = "Authentication"
	StatusLabel         = "PQ readiness"
)

// Line is one summary line: a state, which is one of the fixed words above,
// and the reason for it, for people to read ("" if there is none to give).
type Line struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// String is the line as a report shows it: "No PQ (no post-quantum key
// exchange)".
func (l Line) String() string {
	if l.Reason == "" {
		return l.State
	}
	return l.State + " (" + l.Reason + ")"
}

// Summary is the lines at the top of a report: the key exchange, what the far
// end proves itself with, and the two together.
type Summary struct {
	// KeyEstablishment is one of the key exchange words, Unknown, NoneFound or NotApplicable.
	KeyEstablishment Line `json:"key_establishment"`

	// Authentication is one of the Proof words or Unknown. Its State is "" for
	// a protocol that has no certificates or keys, and the line is left out
	// of the readable reports, which call it AuthenticationLabel. For a client
	// it is about what the client accepts from a server.
	Authentication Line `json:"authentication"`

	// Status is KeyEstablishmentNotReady, CertificateNotReady, Ready, Unknown, NoneFound or NotApplicable.
	// The two lines above give the reason. Reports call it StatusLabel; the
	// code also calls it the overall answer.
	Status Line `json:"pq_readiness"`

	// RefusesClassical says that the policy refuses classical certificates and keys, for
	// the colour of Authentication. It is not saved, as every report read is judged anew.
	RefusesClassical bool `json:"-"`
}

// UnknownSummary is the summary of a report that nothing can be said about.
func UnknownSummary(reason string) Summary {
	return Summary{KeyEstablishment: Line{Unknown, reason}, Status: Line{State: Unknown}}
}

// Proof is the word for the certificate line in a list of many reports, which all have the
// column: "Not used" for a protocol with no certificates or keys, and Unknown for a report
// that could not be read. It is "" for a summary with no answers at all.
func (s Summary) Proof() string {
	switch {
	case s.Authentication.State != "" || s.Status.State == "":
		return s.Authentication.State
	case s.KeyEstablishment.State == Unknown:
		return Unknown
	}
	return ProofNotUsed
}

// Summarise makes a summary from its first two lines. The third follows from
// them and from whether the policy allows a classical certificate
// (Trust.AllowsClassicalCertificates), so it is worked out here and nowhere
// else.
//
// The key exchange comes first: it is what protects traffic recorded today,
// so it has to be put right first.
func (t Trust) Summarise(keyEstablishment, certificate Line) Summary {
	return Summary{KeyEstablishment: keyEstablishment, Authentication: certificate, Status: t.overall(keyEstablishment.State, certificate.State),
		RefusesClassical: !t.AllowsClassicalAuthentication()}
}

func (t Trust) overall(keyEstablishment, certificate string) Line {
	switch keyEstablishment {
	case NoPQ, EncryptionOptional, ClassicalPreferred, PQInSome:
		return Line{State: KeyEstablishmentNotReady}
	case Unknown:
		return Line{State: Unknown}
	case NotApplicable:
		return Line{State: NotApplicable}
	case NoneFound:
		// Never Ready, as nothing was judged, but its certificates may break the policy.
		if (certificate == ProofClassical || certificate == ProofSome) && !t.AllowsClassicalAuthentication() {
			return Line{State: CertificateNotReady}
		}
		return Line{State: NoneFound}
	}
	switch certificate {
	case ProofClassical, ProofSome:
		if !t.AllowsClassicalAuthentication() {
			return Line{State: CertificateNotReady}
		}
	case ProofNotChecked, Unknown:
		// Whatever the certificate is, it cannot hold back an answer that
		// allows either kind.
		if !t.AllowsClassicalAuthentication() {
			return Line{State: Unknown, Reason: "authentication not checked"}
		}
		return Line{State: Ready, Reason: "authentication not checked"}
	}
	return Line{State: Ready}
}
