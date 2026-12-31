package goprog

// What a Go program's TLS does, worked out from the facts in the report: the
// version of Go it was built with, its default GODEBUG settings (kept in its
// file) and those its running copies have in their environment.
//
// The environment's settings replace the defaults one at a time:
// "tlsmlkem=1" turns ML-KEM on in a program built with it off, and
// "tlsmlkem=0" does the opposite.

import (
	"fmt"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/report/goreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/subject"
)

var (
	_ subject.Answering = Finder{}
	_ subject.Able      = Finder{}
)

// AnswerEntries works out what each program does.
func (Finder) AnswerEntries(report *machinereport.Report) {
	for i := range report.GoPrograms {
		answer(&report.GoPrograms[i], report.FIPSMode.IsYes())
	}
}

// Abilities lists what each program does.
func (Finder) Abilities(report *machinereport.Report) []machinereport.Ability {
	list := []machinereport.Ability{}
	for _, g := range report.GoPrograms {
		list = append(list, machinereport.Ability{Part: goreport.PartGoProgram, Item: g.Path, Name: baseName(g.Path), Version: g.Version,
			Capabilities: g.Capabilities, Primitives: g.Primitives, Checks: g.Checks})
	}
	return list
}

// answer works out a program's Capabilities, Primitives and Checks. Without
// TLS, or with a version of Go that cannot be read, only its FIPS module is
// known. fipsMode is the machine's.
func answer(g *goreport.Program, fipsMode bool) {
	g.Capabilities, g.Primitives, g.Checks = []string{}, []string{}, []settingreport.Check{}
	if g.FIPSModule != "" {
		g.Capabilities = append(g.Capabilities, "Go FIPS 140-3 module ("+g.FIPSModule+")")
	}
	if g.BoringCrypto {
		g.Capabilities = append(g.Capabilities, "BoringCrypto (FIPS 140-2 module)")
	}
	version, known := catalogue.GoVersion(g.GoVersion)
	if !g.UsesTLS || !known {
		return
	}

	// Where copies run with different settings the weaker answer is given (no
	// post-quantum key exchange; an older behaviour allowed), as the program
	// cannot be called ready if one copy is not.
	when := " when run with GODEBUG set"
	if len(g.RunningGODEBUG) == 0 {
		when = " by default"
	}
	capability, primitive := "", ""
	for i, godebug := range waysRun(g) {
		can, is := catalogue.GoTLS(version, godebug)
		if g.FIPSOnly || openSSLInFIPS(g, fipsMode) || microsoftInFIPS(g, godebug) {
			can, is = "", catalogue.GoWithout
		}
		noOldTLS := catalogue.GoOnlyTLS13(g.GoVersion, godebug)
		if noOldTLS == "" {
			noOldTLS = catalogue.GoFIPSMode(version, godebug)
		}
		found := checks(version, godebug, noOldTLS)
		if i == 0 {
			capability, primitive, g.Checks = can, is, found
			continue
		}
		if catalogue.GoWeaker(is, primitive) {
			capability, primitive = can, is
		}
		for k := range found {
			if g.Checks[k].Status != allowed && found[k].Status == allowed {
				g.Checks[k] = found[k]
			}
		}
	}
	if capability != "" {
		g.Capabilities = append(g.Capabilities, capability+when)
	}
	if setting := onlyPostQuantum(g); setting != "" && primitive == catalogue.GoMLKEM {
		g.Capabilities = append(g.Capabilities, "only post-quantum key establishment ("+setting+")")
	}
	g.Primitives = append(g.Primitives, primitive)
}

// onlyPostQuantum gives the setting that leaves a program nothing but post-quantum key
// exchange, "" if any of the ways it runs has none.
func onlyPostQuantum(g *goreport.Program) (setting string) {
	for _, godebug := range waysRun(g) {
		if setting = catalogue.GoOnlyPostQuantum(g.GoVersion, godebug); setting == "" {
			return ""
		}
	}
	return setting
}

// cannotConnect says whether a program allows post-quantum key exchange alone while it has
// ML-KEM switched off, in any of the ways it runs. That leaves TLS nothing to use, unless
// (from Go 1.27) the program lists its key exchanges itself.
func cannotConnect(g *goreport.Program) bool {
	return slices.ContainsFunc(waysRun(g), func(godebug map[string]string) bool {
		return catalogue.GoOnlyPostQuantum(g.GoVersion, godebug) != "" && godebug["tlsmlkem"] == "0"
	})
}

// microsoftInFIPS says whether a program that Microsoft's Go built to use OpenSSL is in FIPS
// mode by the way it was built or by GODEBUG, whatever the machine is in. Before Go 1.26 that
// leaves P-256, P-384 and P-521 only. (Others' Go 1.25 keeps ML-KEM with fips140=on.)
//
// Tried in December 2026 with Microsoft's Go 1.25.14 and 1.26.12 on Azure Linux 3 and
// AlmaLinux 10, and seen in Elastic's FIPS agent, built with 1.24.11.
func microsoftInFIPS(g *goreport.Program, godebug map[string]string) bool {
	return microsoftLosesMLKEM(g) && (g.RequiresFIPS || slices.Contains([]string{"on", "only", "debug"}, godebug["fips140"]))
}

// microsoftLosesMLKEM says whether Microsoft's Go built a program, in a version that has no
// ML-KEM in FIPS mode.
func microsoftLosesMLKEM(g *goreport.Program) bool {
	version, known := catalogue.GoVersion(g.GoVersion)
	return g.Microsoft && known && version < 26
}

// openSSLInFIPS says whether a program is one that Red Hat's or Microsoft's Go built to use
// OpenSSL, and is in FIPS mode: the machine is, or GOLANG_FIPS puts a running copy
// in it. It then allows P-256, P-384 and P-521 only, whatever OpenSSL has. Where
// copies differ, one in FIPS mode is enough, as the weaker answer is given. Microsoft's has
// GOFIPS for the same.
//
// Tried on AlmaLinux 10 with Red Hat's Go 1.23.9, 1.24.6, 1.25.9 and 1.26.10; out of
// FIPS mode each is like any other Go.
func openSSLInFIPS(g *goreport.Program, fipsMode bool) bool {
	if !g.OpenSSL || g.Microsoft && !microsoftLosesMLKEM(g) {
		return false
	}
	if len(g.RunningFIPS) == 0 {
		return fipsMode // no copy was seen running
	}
	return slices.Contains(g.RunningFIPS, goreport.FIPSOn) || fipsMode && slices.Contains(g.RunningFIPS, goreport.FIPSMachine)
}

// fipsReason says how a FIPS mode leaves ML-KEM out of a program whose version of
// Go has it, "" if none does, and what can be done about it, "" if nothing can.
func fipsReason(g *goreport.Program, fipsMode bool) (why, advice string) {
	version, known := catalogue.GoVersion(g.GoVersion)
	if !known || !catalogue.GoHasMLKEM(version) {
		return "", ""
	}
	if g.FIPSOnly {
		// Tried in December 2026 with 1.24.13, 1.25.14, 1.26.12 and 1.27.5: P-256, P-384 and P-521 only.
		return "built with BoringCrypto and the package `crypto/tls/fipsonly`, which leaves ML-KEM out in every version of Go released until now", ""
	}
	if microsoftLosesMLKEM(g) {
		return microsoftReason(g, fipsMode)
	}
	if openSSLInFIPS(g, fipsMode) {
		mode := machineInFIPS
		if slices.Contains(g.RunningFIPS, goreport.FIPSOn) {
			mode = "GOLANG_FIPS=1 puts a running copy in FIPS mode"
		}
		return mode + ", in which programs built with Red Hat's version of Go 1.26 or earlier do not support ML-KEM",
			"use a version built with Red Hat's Go 1.27 or later"
	}
	for _, godebug := range waysRun(g) {
		if catalogue.GoFIPSWithoutMLKEM(version, godebug) {
			return "its FIPS mode (GODEBUG fips140=" + godebug["fips140"] + ") has no ML-KEM in this version of Go", "use a version built with Go 1.26 or later"
		}
	}
	return "", ""
}

// machineInFIPS is the start of the reason for a program in FIPS mode because the machine is.
const machineInFIPS = "this machine is in FIPS mode"

// microsoftReason is fipsReason for a program that Microsoft's Go built.
func microsoftReason(g *goreport.Program, fipsMode bool) (why, advice string) {
	mode := "" // what puts the program in FIPS mode
	for _, godebug := range waysRun(g) {
		if microsoftInFIPS(g, godebug) {
			mode = "GODEBUG fips140=" + godebug["fips140"] + " puts it in FIPS mode"
		}
	}
	switch {
	case g.RequiresFIPS:
		mode = "it was built always to run in FIPS mode"
	case mode != "":
	case slices.Contains(g.RunningFIPS, goreport.FIPSOn):
		mode = "GOFIPS=1 or GOLANG_FIPS=1 puts a running copy in FIPS mode"
	case openSSLInFIPS(g, fipsMode):
		mode = machineInFIPS
	default:
		return "", ""
	}
	return mode + ", in which programs built with Microsoft's version of Go 1.25 or earlier do not support ML-KEM", "use a version built with Go 1.26 or later"
}

// weakContainers names the containers whose own settings leave ML-KEM out of the
// program, for the end of a reason: "; seen in Docker container web". "" if there are
// none, or if the program has no ML-KEM without them either.
func weakContainers(g *goreport.Program, fipsMode bool) string {
	hasIt := func(godebug, effect string) bool {
		one := goreport.Program{GoVersion: g.GoVersion, UsesTLS: true, DefaultGODEBUG: g.DefaultGODEBUG, OpenSSL: g.OpenSSL, Microsoft: g.Microsoft, RequiresFIPS: g.RequiresFIPS, FIPSOnly: g.FIPSOnly}
		if godebug != "" {
			one.RunningGODEBUG = []string{godebug}
		}
		if effect != "" {
			one.RunningFIPS = []string{effect}
		}
		answer(&one, fipsMode)
		return slices.Contains(one.Primitives, catalogue.GoMLKEM)
	}
	if !hasIt("", "") {
		return ""
	}
	weak := []string{}
	for _, one := range g.ContainerCopies {
		if !hasIt(one.GODEBUG, one.GolangFIPS) && !slices.Contains(weak, one.Container) {
			weak = append(weak, one.Container)
		}
	}
	if len(weak) == 0 {
		return ""
	}
	slices.Sort(weak)
	more := ""
	if len(weak) > maxContainers {
		more = fmt.Sprintf(" and %d more", len(weak)-maxContainers)
		weak = weak[:maxContainers]
	}
	return "; seen in " + strings.Join(weak, ", ") + more
}

// maxContainers is how many containers a reason names.
const maxContainers = 3

// waysRun gives the settings in force for each way the program is run: its
// defaults alone, if no running copy has settings of its own.
func waysRun(g *goreport.Program) []map[string]string {
	defaults := parseGODEBUG(g.DefaultGODEBUG)
	ways := []map[string]string{}
	if g.RunningWithout || len(g.RunningGODEBUG) == 0 {
		ways = append(ways, defaults)
	}
	for _, text := range g.RunningGODEBUG {
		ways = append(ways, overlay(defaults, text))
	}
	return ways
}

// overlay gives the settings that apply to a program with these defaults when
// it is run with the environment's: the environment's win, and a later
// setting for the same name wins over an earlier one.
func overlay(defaults map[string]string, environment string) map[string]string {
	now := map[string]string{}
	for key, value := range defaults {
		now[key] = value
	}
	for key, value := range parseGODEBUG(environment) {
		now[key] = value
	}
	return now
}

// uncheckedText says in words why the GODEBUG settings of running copies were
// not all seen.
func uncheckedText(why string) string {
	switch why {
	case goreport.UncheckedSystem:
		return "Hordwise does not read it on this system"
	case goreport.UncheckedNoList:
		return "running programs could not be listed"
	case goreport.UncheckedContainer:
		return "a copy in a container could not be looked at"
	case goreport.UncheckedRights:
		return "the scan was not run as root or administrator"
	case goreport.UncheckedUnread:
		return "some running programs could not be read"
	}
	return strings.ReplaceAll(why, "-", " ") // a word from a later version
}
