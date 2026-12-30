package vpn

// This file is the VPN software: whether each VPN program the machine has can
// do ML-KEM at all. It is the second source of the "VPN" answer beside the
// settings (answers.go), as an SSH client's version is for the SSH answer beside
// its ssh_config.
//
// The software is judged by its version alone, so a machine whose software
// cannot do ML-KEM is not ready whatever its connections say, and one with
// the software but no connection yet is told that it is not ready for one.
//
//   - strongSwan has ML-KEM from 6.0.0, the release that added the
//     additional key exchanges of RFC 9370 and the ml plugin.
//   - Libreswan has it from 5.4, but 5.4 and 5.4.1 let a peer skip an
//     additional key exchange (CVE-2026-115846, fixed in 5.4.2), and in FIPS
//     mode it refuses ML-KEM altogether.
//   - Tailscale and NetBird build WireGuard's tunnels themselves, and have added
//     ML-KEM to it: Tailscale from 1.106, by itself between two devices that
//     have it, and NetBird from 0.85, if it is switched on: by NB_ENABLE_PQ_MLKEM, which is
//     read from a running one, or by a saved setting, which is not: its file holds the
//     machine's private keys too.
//   - WireGuard alone has no such software to judge: it is X25519 always, and
//     what matters is each tunnel's pre-shared key (the settings).

import (
	"slices"

	"github.com/dernspur/dernspur/internal/data/catalogue"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/data/report/vpnreport"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/util/vercmp"
)

// hasMLKEM says whether a version of the VPN software has ML-KEM.
func hasMLKEM(name, version string) bool {
	return catalogue.Of(catalogue.Evidence{Name: name, Version: version}).Can(catalogue.MLKEM)
}

// softwareParts are the "VPN" parts of the software found: can it do ML-KEM?
func softwareParts(report *machinereport.Report) []subject.StackPart {
	fips := report.FIPSMode.IsYes()
	parts := []subject.StackPart{}
	for _, program := range report.VPNSoftware {
		part := subject.StackPart{PQPart: machinereport.PQPart{Protocol: readinessProtocol, Path: program.Program, Name: program.Name, Version: program.Version,
			What:    softwarereport.VersionText(program.Name, program.Version),
			RestsOn: catalogue.KEMsOf(catalogue.MLKEM)}, File: program.Program}
		switch {
		case !vercmp.Readable(program.Version):
			part.NotKnown("version not known")
		case !hasMLKEM(program.Name, program.Version):
			part.NotReady(program.Name + " has ML-KEM only from " + catalogue.Since(program.Name, catalogue.MLKEM))
		case program.Name == "Libreswan" && vercmp.Before(program.Version, 5, 4, 2):
			part.NotReady("this Libreswan lets the other side skip an additional key exchange (CVE-2026-115846, fixed in 5.4.2)")
		case program.Name == "Libreswan" && fips:
			part.NotReady("this machine is in FIPS mode, in which Libreswan does not support ML-KEM")
		case program.Name == "NetBird":
			switch program.MLKEMSetting {
			case vpnreport.On:
				part.Ready("its ML-KEM is switched on, and is used with every device that has it on too")
			case vpnreport.Off:
				part.NotReady("its ML-KEM is switched off (`NB_ENABLE_PQ_MLKEM`)")
			default:
				part.NotKnown("its ML-KEM is off unless switched on, with `NB_ENABLE_PQ_MLKEM=true` or `netbird up --enable-pq-mlkem`. " +
					"The first was not seen, and the second is not read, as that file holds private keys")
			}
		case program.Name == "Tailscale":
			part.Ready("uses ML-KEM with every device that has Tailscale " + catalogue.Since(program.Name, catalogue.MLKEM) + " or later")
		default:
			part.Ready("supports ML-KEM, if its settings ask for it")
		}
		parts = append(parts, part)
	}
	return parts
}

// softwareRows are the rows of the SOFTWARE table. The answers are the readiness
// summary's, which the policy file has had its say in; without one, none is given.
func softwareRows(report *machinereport.Report, r *machinereport.PQReadiness, d subject.Drawing) [][]string {
	rows := [][]string{}
	for _, program := range report.VPNSoftware {
		row := []string{softwarereport.VersionText(program.Name, program.Version), "", "", program.Program}
		if r != nil {
			// A connection's part has a name of its own (Item), and the software's has none.
			if i := slices.IndexFunc(r.Parts, func(p machinereport.PQPart) bool {
				return p.Protocol == readinessProtocol && p.Item == "" && p.Name == program.Name && p.Version == program.Version && p.Path == program.Program
			}); i >= 0 {
				row[1], row[2] = d.AnswerText(r.Parts[i].PostQuantum), r.Parts[i].Why
			}
		}
		rows = append(rows, row)
	}
	return rows
}
