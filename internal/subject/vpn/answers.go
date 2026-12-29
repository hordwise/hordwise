package vpn

// This file answers "VPN" in the post-quantum readiness, from the settings in
// the report: will traffic recorded today stay secret once quantum computers
// exist?
//
// A network scan sees a VPN only where it listens. A machine that only
// connects out (a branch office's gateway, a road-warrior laptop) shows
// nothing to it, yet its traffic is as exposed. Reading the settings
// covers both ends.
//
//   - IPsec (strongSwan, Libreswan): a connection is ready if its first
//     proposal asks for ML-KEM first, so that a peer that prefers it gets
//     it. It may still accept a peer without ML-KEM, the same rule as for
//     an IKE server scanned over the network. A connection
//     without proposals uses the program's default ones, which have no
//     ML-KEM (strongSwan 6.0.6 seen on the wire, Libreswan 5.4.2 with
//     "ipsec algparse"; Red Hat's crypto policy adds none for Libreswan
//     either). IKEv1 has no ML-KEM at all. In FIPS mode Libreswan
//     (5.4.2) refuses ML-KEM and does not load the connection, while
//     strongSwan (using OpenSSL 3.5's FIPS provider) accepts it.
//     Libreswan has ML-KEM only from 5.4 (4.12 refuses the connection),
//     and 5.4 and 5.4.1 let a peer skip an additional key exchange
//     (CVE-2026-115846, fixed in 5.4.2), so for Libreswan the installed
//     version, from its package, is checked too.
//   - WireGuard: always X25519, so ready only if every peer has a
//     pre-shared key, which is mixed into the keys.
//
// The ESP (traffic) proposals are listed but do not change the answer: the
// traffic's keys come from the IKE exchange's keys.

import (
	"slices"
	"strconv"
	"strings"

	"github.com/dernspur/dernspur/internal/data/catalogue"
	"github.com/dernspur/dernspur/internal/data/report/ikereport"
	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/vpnreport"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/subject/vpn/ikeproposal"
	"github.com/dernspur/dernspur/internal/util/vercmp"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// answerIPsec fills in an entry's answer, from what the entry
// records: its proposals are parsed again as they were when it was read.
// trust is what counts as post-quantum: a connection is not ready if the one it
// asks for first is not trusted.
func answerIPsec(trust judgement.Trust, entry *vpnreport.IPsecConnection, fips bool, libreswan string) {
	proposals := ikeproposal.ParseProposals(entry.Software, entry.Proposals)
	entry.PostQuantum, entry.Why = ipsecAnswer(entry, proposals, fips, libreswan)
	if entry.PostQuantum != machinereport.ReadyYes {
		return
	}
	trusted := func(id int) bool { return trust.HasKEM(ikereport.DescribeKeyEstablishment(id).Primitives) }
	if !proposals[0].Prefers(trusted) {
		keys := subject.CountKeyEstablishmentMethods(trust)
		for _, a := range entry.KeyEstablishment {
			keys.Add(a.Name, a.Primitives)
		}
		entry.PostQuantum, entry.Why = machinereport.ReadyNo, entry.Why+"; "+keys.Refused()
	}
}

// requiresTrusted says whether every exchange a connection allows has a
// post-quantum part that counts, so that its classical ones are never used
// alone.
func requiresTrusted(trust judgement.Trust, entry *vpnreport.IPsecConnection) bool {
	trusted := func(id int) bool { return trust.HasKEM(ikereport.DescribeKeyEstablishment(id).Primitives) }
	proposals := ikeproposal.ParseProposals(entry.Software, entry.Proposals)
	return entry.PostQuantum == machinereport.ReadyYes && !entry.AddsDefault && entry.IKEVersion == "IKEv2" &&
		!slices.ContainsFunc(proposals, func(p ikeproposal.Proposal) bool { return !p.Requires(trusted) })
}

// ipsecAnswer works out whether a peer that prefers ML-KEM gets it from a
// connection. proposals are its proposals, parsed. libreswan is the installed
// Libreswan's version, "" if not known.
func ipsecAnswer(c *vpnreport.IPsecConnection, proposals []ikeproposal.Proposal, fips bool, libreswan string) (answer, why string) {
	requires, offers := len(proposals) > 0, false
	needsAdditional := false // some proposal relies on an additional round
	mlkem := []string{}
	for _, p := range proposals {
		requires = requires && p.RequiresMLKEM()
		offers = offers || p.OffersMLKEM()
		needsAdditional = needsAdditional || !p.RequiresMLKEMFirst()
	}
	isLibreswan := c.Software == "Libreswan" && libreswan != ""
	for _, name := range ikeproposal.AllKeyEstablishmentMethods(proposals) {
		if id, _ := ikeproposal.KeyEstablishmentID(name); ikeproposal.IsMLKEM(id) {
			mlkem = append(mlkem, ikereport.DescribeKeyEstablishment(id).Name)
		}
	}
	switch {
	case c.IKEVersion == "IKEv1":
		return machinereport.ReadyNo, "IKEv1, which has no post-quantum key establishment"
	case c.Proposals == "":
		return machinereport.ReadyNo, c.Software + "'s default proposals have no ML-KEM"
	case c.Software == "Libreswan" && fips && offers:
		return machinereport.ReadyNo, "asks for " + strings.Join(mlkem, ", ") + ", but Libreswan refuses ML-KEM in FIPS mode and does not load the connection"
	case isLibreswan && offers && !hasMLKEM(c.Software, libreswan):
		return machinereport.ReadyNo, "asks for " + strings.Join(mlkem, ", ") + ", but Libreswan " + libreswan + " does not support ML-KEM, which needs " + catalogue.Since(c.Software, catalogue.MLKEM) + " or later, and does not load the connection"
	case !offers:
		return machinereport.ReadyNo, "no ML-KEM in its proposals"
	case !proposals[0].Prefers(ikeproposal.IsMLKEM):
		return machinereport.ReadyNo, "offers " + strings.Join(mlkem, ", ") + ", but puts classical key establishment first"
	case isLibreswan && needsAdditional && vercmp.Before(libreswan, 5, 4, 2):
		// The software is not ready for the same reason (software.go).
		return machinereport.ReadyNo, "asks for " + strings.Join(mlkem, ", ") + " first, but Libreswan " + libreswan + " lets the other side skip the additional key exchange (CVE-2026-115846, fixed in 5.4.2)"
	// From here on a peer that prefers ML-KEM gets it. The reason says which
	// others are let in without it.
	case requires && c.AddsDefault:
		return machinereport.ReadyYes, "asks for " + strings.Join(mlkem, ", ") + " first; strongSwan also adds its default proposals (without ML-KEM) because the `ike=` list does not end with \"!\""
	case requires && c.IKEVersion == "IKEv1 or IKEv2":
		return machinereport.ReadyYes, "requires " + strings.Join(mlkem, ", ") + " with IKEv2, but also accepts IKEv1, which has none"
	case requires:
		return machinereport.ReadyYes, "requires " + strings.Join(mlkem, ", ")
	}
	return machinereport.ReadyYes, "asks for " + strings.Join(mlkem, ", ") + " first, but also accepts connections without it"
}

// answerWireGuard fills in a tunnel's answer, from its peer counts. A
// tunnel with no peers carries no traffic, and has no answer.
func answerWireGuard(entry *vpnreport.WireGuardTunnel) {
	without := entry.Peers - entry.PeersWithPresharedKey - entry.PeersKeyElsewhere
	entry.PostQuantum = ""
	switch {
	case entry.Peers == 0:
		entry.Why = "its settings name no peers"
	case without == 0 && entry.PeersKeyElsewhere == 0:
		entry.PostQuantum, entry.Why = machinereport.ReadyYes, "every peer has a pre-shared key, which protects the traffic even if X25519 is broken"
	case without == 0:
		entry.PostQuantum, entry.Why = machinereport.ReadyUnknown, "the pre-shared key of "+wording.Count(entry.PeersKeyElsewhere, "peer")+" is kept outside the file, where Dernspur cannot check it"
	case without == entry.Peers:
		entry.PostQuantum, entry.Why = machinereport.ReadyNo, "no peer has a pre-shared key, which means that only X25519 protects the traffic"
	default:
		entry.PostQuantum, entry.Why = machinereport.ReadyNo, strconv.Itoa(without)+" of "+wording.Count(entry.Peers, "peer")+" have no pre-shared key, which means that only X25519 protects their traffic"
		if without == 1 {
			entry.Why = "1 of " + wording.Count(entry.Peers, "peer") + " has no pre-shared key, which means that only X25519 protects its traffic"
		}
	}
}

// vpnParts are the "VPN" parts of the readiness summary.
func vpnParts(v *vpnreport.Settings) []machinereport.PQPart {
	parts := []machinereport.PQPart{}
	for _, c := range v.IPsec {
		parts = append(parts, machinereport.PQPart{Protocol: machinereport.AnswerVPN, Name: c.Software, Item: c.Name, What: c.Software + " connection " + c.Name, Path: c.File, PostQuantum: c.PostQuantum, Why: c.Why})
	}
	for _, t := range v.WireGuard {
		if t.PostQuantum == "" {
			continue // no peers: no traffic
		}
		parts = append(parts, machinereport.PQPart{Protocol: machinereport.AnswerVPN, Name: "WireGuard", Item: t.Name, What: "WireGuard tunnel " + t.Name + " (" + t.Source + ")", Path: t.File, PostQuantum: t.PostQuantum, Why: t.Why})
	}
	for _, path := range v.NotRead {
		parts = append(parts, machinereport.PQPart{Protocol: machinereport.AnswerVPN, What: "VPN settings", Path: path, PostQuantum: machinereport.ReadyUnknown, Why: "not readable. To read them, run Dernspur as root"})
	}
	return parts
}
