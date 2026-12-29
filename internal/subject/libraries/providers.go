package libraries

// An OpenSSL that gets ML-KEM from a provider. OpenSSL 3.0 to 3.4 have none of their own,
// and the Open Quantum Safe project's provider (oqsprovider) brings it to them. Two things
// are needed, both in openssl.cnf: the provider switched on, and a list of groups that has
// one of ML-KEM, as OpenSSL's own list there has none. Without the list a client does not
// offer ML-KEM, and a server turns away a client that wants nothing else.
//
// Tried with real handshakes in December 2026: OpenSSL 3.0.13 with oqsprovider 0.8.0, and
// 3.4.0 with 0.9.0. Microsoft's Azure Linux 3 has a provider of its own (symcryptprovider
// 1.10.2 with OpenSSL 3.3.7), which is on as installed, and follows the same rules.

import (
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/catalogue"
	"github.com/dernspur/dernspur/internal/data/opensslrules"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/opensslreport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/util/vercmp"
)

// answerByProvider gives a part the answer of an OpenSSL with no ML-KEM of its own.
// policyTLS is what the machine's crypto policy says of TLS.
func answerByProvider(report *machinereport.Report, library softwarereport.Library, policyTLS policyAnswer, part *subject.StackPart) {
	part.NotReady(noMLKEMWhy(library))
	if library.Name != "OpenSSL" || vercmp.Before(library.UpstreamVersion, 3) {
		return
	}
	// In FIPS mode only the FIPS provider's algorithms are used.
	if library.FoundBy == "library folder" && report.FIPSMode.IsYes() && usesFIPSProvider(report, library) {
		return
	}
	own := []opensslreport.AddedProvider{}
	for _, added := range report.OpenSSLProviders {
		if added.Library == library.Path {
			own = append(own, added)
		}
	}
	if len(own) == 0 {
		return
	}
	policy := policyAnswer{} // an image's own is not looked at here
	if len(own[0].Images) == 0 {
		policy = libraryPolicyAllows(report.CryptoPolicy, library.Name, policyTLS)
	}
	if len(own[0].Images) == 0 || report.ReadinessFacts == nil {
		if best := bestProvider(own, library.UpstreamVersion, policy); best.PostQuantum != "" {
			part.PQPart = withAnswer(part.PQPart, best)
			if part.BySettings {
				part.Why += howToAsk(report, own[0].Config)
			}
		}
		return
	}

	// Images share the library, and each has settings of its own.
	answers := []machinereport.AnswerInImage{}
	for _, image := range report.ReadinessFacts.Images {
		if image.Container || !image.Holds(library.Path) {
			continue
		}
		answer := machinereport.AnswerInImage{Image: image.Name, Layers: image.Layers, PostQuantum: part.PostQuantum, Why: part.Why}
		here := slices.DeleteFunc(slices.Clone(own), func(added opensslreport.AddedProvider) bool {
			return !slices.ContainsFunc(added.Images, func(i opensslreport.ProviderImage) bool {
				return i.Name == image.Name && slices.Equal(i.Layers, image.Layers)
			})
		})
		if best := bestProvider(here, library.UpstreamVersion, policy); best.PostQuantum != "" {
			answer.PostQuantum, answer.Why, answer.RestsOn = best.PostQuantum, best.Why, best.RestsOn
			if best.PostQuantum == machinereport.ReadyNo {
				answer.Why += howToAsk(report, here[0].Config)
			}
		}
		answers = append(answers, answer)
	}
	if len(answers) == 0 {
		return
	}
	// The library counts by the worst of them.
	worst := answers[0]
	for _, answer := range answers {
		if rank(answer.PostQuantum) < rank(worst.PostQuantum) {
			worst = answer
		}
	}
	part.PQPart = withAnswer(part.PQPart, worst)
	if slices.ContainsFunc(answers, func(a machinereport.AnswerInImage) bool {
		return a.PostQuantum != worst.PostQuantum || a.Why != worst.Why
	}) {
		part.InImages = answers
		switch {
		case worst.Why == noMLKEMWhy(library):
			part.Why += "; some of the images that have it add a provider with ML-KEM, and some do not"
		case worst.PostQuantum == machinereport.ReadyNo:
			part.Why = "has ML-KEM from a provider, but offers it only when a setting asks for it, and in some of the images that have it none does"
		}
	}
}

// howToAsk is the advice for an OpenSSL whose provider has ML-KEM and whose configuration
// does not ask for it.
func howToAsk(report *machinereport.Report, config string) string {
	return subject.ToFix(report.Trust, "put `Groups = "+catalogue.HybridGroup+":X25519` in the section that `system_default` names in `"+config+"`")
}

// rank puts the answers in order, the worst first.
func rank(answer string) int {
	return slices.Index([]string{machinereport.ReadyNo, machinereport.ReadyUnknown, machinereport.ReadyYes}, answer)
}

// withAnswer gives a part, which has the answer of its version alone, this one.
func withAnswer(part machinereport.PQPart, answer machinereport.AnswerInImage) machinereport.PQPart {
	// With a provider that has ML-KEM it is a setting that is missing, and not an update.
	part.BySettings = answer.PostQuantum == machinereport.ReadyNo && answer.Why != part.Why
	part.PostQuantum, part.Why, part.RestsOn = answer.PostQuantum, answer.Why, answer.RestsOn
	return part
}

// bestProvider gives the answer of the provider that does the most, one with no
// PostQuantum if none has to do with ML-KEM.
func bestProvider(added []opensslreport.AddedProvider, version string, policy policyAnswer) (best machinereport.AnswerInImage) {
	for _, one := range added {
		if answer := providerAnswer(one, version, policy); best.PostQuantum == "" || rank(answer.PostQuantum) > rank(best.PostQuantum) {
			best = answer
		}
	}
	return best
}

// providerAnswer judges one provider that is switched on: PostQuantum is "" if it has
// nothing to do with ML-KEM.
func providerAnswer(added opensslreport.AddedProvider, version string, policy policyAnswer) machinereport.AnswerInImage {
	answer := machinereport.AnswerInImage{PostQuantum: machinereport.ReadyUnknown}
	setting, list := groupList(added.Settings)
	asked := list != "" && opensslrules.NamesMLKEM(list)
	if strings.Contains(list, "?") && vercmp.Before(version, 3, 3) {
		asked = false // OpenSSL has "?" from 3.3; before that it takes no notice of such a list
	}
	provider := "`" + added.Provider + "`"
	switch {
	case added.File == "" && !asked, added.File != "" && !added.HasMLKEM:
		return machinereport.AnswerInImage{}
	case added.File == "":
		answer.Why = "its `openssl.cnf` switches on the provider " + provider + ", which may give it ML-KEM, but the provider's file was not found"
	case strings.Contains(list, "$"):
		answer.Why = "has ML-KEM from the provider " + provider + ", but `" + setting + "` takes the groups from a variable, which is not followed"
	case asked || list == "" && added.UsesCryptoPolicy && len(policy.restsOn) > 0:
		answer.PostQuantum, answer.Why = machinereport.ReadyYes, "supports ML-KEM, with the provider "+provider
		if answer.RestsOn = policy.restsOn; asked {
			answer.RestsOn = sizesNamed(list)
		}
	case list == "" && added.UsesCryptoPolicy && len(added.Images) > 0:
		answer.Why = "has ML-KEM from the provider " + provider + ", but whether its crypto policy asks for it is not known"
	default:
		answer.PostQuantum = machinereport.ReadyNo
		answer.Why = "has ML-KEM from the provider " + provider + ", but offers it only when a setting asks for it"
	}
	return answer
}

// sizesNamed gives the primitives ("ML-KEM-768") of the ML-KEM groups that a list names.
func sizesNamed(list string) []string {
	plain := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(list))
	return slices.DeleteFunc(catalogue.KEMsOf(catalogue.MLKEM), func(primitive string) bool {
		return !strings.Contains(plain, strings.ToLower(strings.ReplaceAll(primitive, "-", "")))
	})
}

// groupList gives the setting for the key exchange groups, and its value; both are "" if
// there is none.
func groupList(settings []string) (setting, list string) {
	for _, one := range settings {
		name, value, _ := strings.Cut(one, " = ")
		if slices.Contains([]string{"groups", "curves"}, opensslrules.SettingName(name)) {
			setting, list = one, value
		}
	}
	return setting, list
}

// providerText describes a provider for the CBOM: its name, its file, what switches it on
// and the groups asked for.
func providerText(added opensslreport.AddedProvider) string {
	text := added.Provider
	if added.File != "" {
		text += " (" + added.File + ")"
	}
	text += ", switched on in " + added.Config
	if setting, _ := groupList(added.Settings); setting != "" {
		text += "; " + setting
	}
	return text
}
