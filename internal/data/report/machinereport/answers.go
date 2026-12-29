package machinereport

// The answers of a machine's post-quantum readiness, one for each topic. They
// are one list, so that a topic added later is in the same place as the
// first ones, in the program and in the JSON report.

import "slices"

// The ids of the answers there are now. A readiness part carries the id of
// the answer it counts towards (PQPart.Protocol). They are in the JSON
// report, so they never change.
const (
	AnswerTLS = "tls"
	AnswerSSH = "ssh"

	// AnswerVPN: "yes" means every IPsec connection asks for ML-KEM first and every
	// WireGuard tunnel has a pre-shared key on every peer.
	AnswerVPN = "vpn"

	// AnswerDisk is about encrypted volumes: "yes" means that none can be
	// unlocked using public-key cryptography.
	AnswerDisk = "data_at_rest"

	// AnswerCertificate is about the machine's own certificates: "yes" means
	// every certificate's key, signature and chain is post-quantum.
	AnswerCertificate = "certificates"

	// AnswerSSHKeys is about the machine's SSH servers: "yes" means each offers
	// a post-quantum host key and accepts post-quantum keys for logging in.
	AnswerSSHKeys = "ssh_keys"
)

// TopicAnswer is the answer for one topic.
type TopicAnswer struct {
	ID    string `json:"id"`    // AnswerTLS and the others
	Label string `json:"label"` // what the readable reports call it: "Data at rest"

	// Answer is ReadyYes, ReadyPartly, ReadyNo, ReadyUnknown or ReadyNone.
	Answer string `json:"answer"`

	// HarvestNow is true if the answer is about traffic that can be recorded
	// today and read later, and so counts in "harvest now, decrypt later".
	HarvestNow bool `json:"harvest_now"`
}

// Answers are the answers of one machine or container image. A topic that was
// not looked for, or does not apply, has none.
type Answers []TopicAnswer

// Of gives the answer with an id, "" if there is none.
func (a Answers) Of(id string) string {
	for _, answer := range a {
		if answer.ID == id {
			return answer.Answer
		}
	}
	return ""
}

// Set adds an answer, or replaces the one with its id.
func (a *Answers) Set(answer TopicAnswer) {
	if i := slices.IndexFunc(*a, func(other TopicAnswer) bool { return other.ID == answer.ID }); i >= 0 {
		(*a)[i] = answer
		return
	}
	*a = append(*a, answer)
}

// topics are the answers above, without an answer, for NewAnswers.
var topics = []TopicAnswer{
	{ID: AnswerTLS, Label: "TLS", HarvestNow: true},
	{ID: AnswerSSH, Label: "SSH", HarvestNow: true},
	{ID: AnswerVPN, Label: "VPN", HarvestNow: true},
	{ID: AnswerDisk, Label: "Data at rest"},
	{ID: AnswerCertificate, Label: "Certificates"},
	{ID: AnswerSSHKeys, Label: "SSH keys"},
}

// topicOf gives the topic with an id. One that is not known has its id for a label.
func topicOf(id string) TopicAnswer {
	for _, topic := range topics {
		if topic.ID == id {
			return topic
		}
	}
	return TopicAnswer{ID: id, Label: id}
}

// AnswerLabel is what the readable reports call the topic with an id: "TLS" for
// AnswerTLS, "Data at rest" for AnswerDisk.
func AnswerLabel(id string) string { return topicOf(id).Label }

// NewAnswers makes answers from ids of the topics above, each followed by its
// answer.
func NewAnswers(pairs ...string) Answers {
	answers := Answers{}
	for i := 0; i+1 < len(pairs); i += 2 {
		answer := topicOf(pairs[i])
		answer.Answer = pairs[i+1]
		answers.Set(answer)
	}
	return answers
}
