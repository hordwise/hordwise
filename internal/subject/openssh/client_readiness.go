package openssh

// Whether each OpenSSH client offers a post-quantum key exchange, from its settings
// and version. The client's default list is the server's: sntrup761x25519 from OpenSSH
// 9.0 and mlkem768x25519 from 9.9 (first from 10.0). Its order matters as well, as the
// server takes the first method that it supports (clientKexOrder).
//
// Other copies of ssh (found by the disk search) have their own configuration and are
// judged by their version alone. JudgedByConfig tells the two apart.

import (
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensshreport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
)

// clientKexAnswer judges a KexAlgorithms value of a client's settings: the one
// for every connection, or one for some hosts only.
func clientKexAnswer(client opensshreport.Client, setting string) (answer, why string, restsOn []string) {
	if client.WindowsBuild && windowsBuildLacksPQ(client.Version) {
		return machinereport.ReadyNo, windowsLacksPQ, nil
	}
	answer, why, restsOn = clientKexOrder(setting, client.Version)
	return answer, strings.ReplaceAll(why, "sshd's", "ssh's"), restsOn
}

// overrideAnswer says in the report whether the hosts that a setting is for
// get a post-quantum key exchange.
func overrideAnswer(client opensshreport.Client, setting string) string {
	answer, why, _ := clientKexAnswer(client, setting)
	switch {
	case strings.HasSuffix(why, triesClassical):
		return why
	case answer == machinereport.ReadyYes:
		return "post-quantum key establishment offered"
	case answer == machinereport.ReadyNo:
		return "no post-quantum key establishment"
	}
	return "not known, as the version of ssh is not known"
}

// clientParts gives the readiness of each OpenSSH client whose settings
// were read.
func clientParts(report *machinereport.Report) []machinereport.PQPart {
	parts := []machinereport.PQPart{}
	for _, client := range report.SSHClients {
		if client.Unreadable != "" {
			continue
		}
		part := machinereport.PQPart{Protocol: machinereport.AnswerSSH, Kind: machinereport.KindProgram, Name: "OpenSSH client", Version: client.Version, What: softwarereport.VersionText("OpenSSH client", client.Version), Path: client.Path}
		if client.WindowsBuild {
			part.Name, part.What = "Windows OpenSSH client", softwarereport.VersionText("Windows OpenSSH client", client.Version)
		}
		part.PostQuantum, part.Why, part.RestsOn = clientKexAnswer(client, client.KexSetting)
		if client.KexSetIn != "" {
			part.Why += " (set in " + client.KexSetIn + ")"
		}
		if n := len(client.Overrides); n > 0 {
			part.Why += "; " + overrideText(client.Overrides)
		}
		parts = append(parts, part)
	}
	return parts
}

// overrideText says how many settings apply to some connections or users
// only.
func overrideText(overrides []opensshreport.ClientOverride) string {
	if len(overrides) == 1 {
		return "1 other setting applies only to some hosts"
	}
	return strconv.Itoa(len(overrides)) + " other settings apply only to some hosts"
}

// JudgedByConfig says whether an ssh program is one whose settings were read
// (the client's own part gives its answer), so the version-only answer for
// the same file is left out. Windows file names are not case-sensitive, and
// a 32-bit scan sees System32 as Sysnative.
func JudgedByConfig(report *machinereport.Report, path string) bool {
	same := func(p string) string {
		return strings.ReplaceAll(strings.ToLower(strings.ReplaceAll(p, `\`, "/")), "/sysnative/", "/system32/")
	}
	for _, client := range report.SSHClients {
		if client.Program != "" && same(client.Program) == same(path) {
			return true
		}
	}
	return false
}
