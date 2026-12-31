package openssh

// Judging a key exchange list, for the server, the client and both in containers.

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/opensshrules"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/util/vercmp"
)

// isPQKex says whether a key exchange name is a post-quantum one.
func isPQKex(name string) bool {
	return catalogue.HasKEM(sshreport.KeyEstablishmentPrimitives(name))
}

// kexAnswer judges a KexAlgorithms setting. version is the server's ("" if
// not known), needed when sshd's default list is part of the answer: no
// setting, or one starting "+" (add to the default), "^" (put first) or
// "-" (remove from it; these may use wildcards). restsOn are the
// post-quantum algorithms of the key exchanges that make it ready.
func kexAnswer(setting, version string) (answer, why string, restsOn []string) {
	operator := ""
	if setting != "" && strings.ContainsRune("+-^", rune(setting[0])) {
		operator, setting = setting[:1], setting[1:]
	}
	names := []string{}
	for _, name := range strings.Split(setting, ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	// A list, or an addition, that names a post-quantum one: no need to
	// know the default.
	if operator != "-" {
		allowed := []string{}
		for _, name := range names {
			if isPQKex(name) {
				allowed = append(allowed, name)
			}
		}
		for _, kex := range catalogue.OpenSSHKeyEstablishmentMethods { // wildcards
			if opensshrules.MatchesAny(names, kex.Name) && !slices.Contains(allowed, kex.Name) {
				allowed = append(allowed, kex.Name)
			}
		}
		if len(allowed) > 0 {
			return machinereport.ReadyYes, "`KexAlgorithms` allows " + strings.Join(allowed, ", "), postQuantumOf(allowed)
		}
		if operator == "" && len(names) > 0 {
			return machinereport.ReadyNo, "`KexAlgorithms` lists no post-quantum key establishment", nil
		}
	}

	if !vercmp.Readable(version) {
		return machinereport.ReadyUnknown, "sshd's default key establishment methods apply, and its version is not known", nil
	}
	left := []string{}
	for _, kex := range catalogue.OpenSSHKeyEstablishmentMethods {
		if kex.In(version) && !(operator == "-" && opensshrules.MatchesAny(names, kex.Name)) {
			left = append(left, kex.Name)
		}
	}
	switch {
	case len(left) > 0:
		return machinereport.ReadyYes, "sshd's default key establishment methods include " + strings.Join(left, ", "), postQuantumOf(left)
	case operator == "-" && vercmp.AtLeast(version, 9, 0):
		return machinereport.ReadyNo, "`KexAlgorithms` removes every post-quantum key establishment method", nil
	}
	return machinereport.ReadyNo, "post-quantum key establishment on by default only from OpenSSH 9.0", nil
}

// clientKexOrder is kexAnswer for a client, whose order decides: a server takes the
// first method on the client's list that it supports. A list that starts with a
// classical method uses that one with nearly every server, although it also holds a
// post-quantum one. Apple's settings do this ("KexAlgorithms ^ecdh-sha2-nistp256"): a
// real connection from macOS 26 to its own sshd agreed ecdh-sha2-nistp256, December 2026.
func clientKexOrder(setting, version string) (answer, why string, restsOn []string) {
	answer, why, restsOn = kexAnswer(setting, version)
	if answer != machinereport.ReadyYes || !triesClassicalFirst(setting, version) {
		return answer, why, restsOn
	}
	supported := "post-quantum key establishment"
	if slices.ContainsFunc(restsOn, func(name string) bool { return strings.HasPrefix(name, "ML-KEM") }) {
		supported = "ML-KEM"
	}
	return machinereport.ReadyUnknown, "supports " + supported + triesClassical, restsOn
}

// triesClassical ends the reason of a client that puts a classical method first.
const triesClassical = ", but tries classical first"

// triesClassicalFirst says whether the first method on a client's list is a classical
// one. The setting must allow a post-quantum one.
func triesClassicalFirst(setting, version string) bool {
	rest, added := strings.CutPrefix(setting, "+")
	switch {
	case setting == "" || strings.HasPrefix(setting, "-"):
		return false // the default lists its post-quantum methods first
	case added && !vercmp.Readable(version):
		return false // not known: nothing is claimed
	case added:
		// The names come after the default, which starts with a post-quantum
		// method if it has one. OpenSSH leaves out a name that is there already.
		inDefault := slices.ContainsFunc(catalogue.OpenSSHKeyEstablishmentMethods, func(kex catalogue.KeyEstablishment) bool { return kex.In(version) })
		return !inDefault && rest != ""
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(setting, "^"), ",")
	first = strings.TrimSpace(first)
	wildcard := slices.ContainsFunc(catalogue.OpenSSHKeyEstablishmentMethods, func(kex catalogue.KeyEstablishment) bool {
		return opensshrules.MatchesAny([]string{first}, kex.Name)
	})
	return !isPQKex(first) && !wildcard
}

// postQuantumOf gives the post-quantum algorithms in key exchanges, each once.
func postQuantumOf(names []string) []string {
	found := []string{}
	for _, name := range names {
		for _, primitive := range sshreport.KeyEstablishmentPrimitives(name) {
			if catalogue.IsKEM(primitive) && !slices.Contains(found, primitive) {
				found = append(found, primitive)
			}
		}
	}
	return found
}

// windowsKexAnswer judges Microsoft's build, which got post-quantum key
// exchange later than other OpenSSH: 9.5, as shipped with Windows Server
// 2025, offers none (checked with a network scan, although the program
// holds the name of one), and the Windows port (github.com/PowerShell/
// Win32-OpenSSH) added mlkem768x25519-sha256 and sntrup761x25519-sha512 in
// 10.0: both its 10.0 and 10.4 previews offer them by default (checked
// with network scans).
func windowsKexAnswer(setting, version string) (answer, why string, restsOn []string) {
	if windowsBuildLacksPQ(version) {
		return machinereport.ReadyNo, windowsLacksPQ, nil
	}
	return kexAnswer(setting, version)
}

// windowsLacksPQ is the reason for a build of Microsoft's that windowsBuildLacksPQ finds.
const windowsLacksPQ = "Microsoft's OpenSSH has post-quantum key establishment only from 10.0"

// windowsBuildLacksPQ says whether a version of Microsoft's build is too old for
// post-quantum key establishment, whatever its settings.
func windowsBuildLacksPQ(version string) bool {
	return vercmp.Readable(version) && !catalogue.WindowsOpenSSHIsPQ(version)
}
