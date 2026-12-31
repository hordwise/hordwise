package libraries

// An OpenSSL whose openssl.cnf leaves it only its FIPS provider's algorithms, on a machine
// that need not be in FIPS mode. Whether it has ML-KEM is then a matter of that provider's
// version, which can be older than its own (opensslrules.FIPSProviderLacks).

import (
	"slices"

	"github.com/hordwise/hordwise/internal/data/opensslrules"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensslreport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
	"github.com/hordwise/hordwise/internal/subject"
)

// fipsOnlyPhrase begins the reasons, which help.go explains.
const fipsOnlyPhrase = "its `openssl.cnf` allows only the algorithms of its FIPS provider"

// fipsOnly gives the entries about this OpenSSL.
func fipsOnly(report *machinereport.Report, library softwarereport.Library) []opensslreport.FIPSOnly {
	own := []opensslreport.FIPSOnly{}
	for _, only := range report.OpenSSLFIPSOnly {
		if only.Library == library.Path {
			own = append(own, only)
		}
	}
	return own
}

// answerByFIPSOnly changes the answer of an OpenSSL that has ML-KEM itself. ready is the
// reason that it is ready in an image whose openssl.cnf does not do this.
func answerByFIPSOnly(report *machinereport.Report, library softwarereport.Library, own []opensslreport.FIPSOnly, ready string, part *subject.StackPart) {
	answers := []machinereport.AnswerInImage{}
	if len(own[0].Images) > 0 && report.ReadinessFacts != nil {
		// Images share the library, and each has settings of its own.
		for _, image := range report.ReadinessFacts.Images {
			if image.Container || !image.Holds(library.Path) {
				continue
			}
			answer := machinereport.AnswerInImage{PostQuantum: machinereport.ReadyYes, Why: ready}
			for _, only := range own {
				if slices.ContainsFunc(only.Images, func(i opensslreport.ProviderImage) bool {
					return i.Name == image.Name && slices.Equal(i.Layers, image.Layers)
				}) {
					answer = fipsOnlyAnswer(only)
				}
			}
			answer.Image, answer.Layers = image.Name, image.Layers
			answers = append(answers, answer)
		}
	}
	if len(answers) == 0 {
		for _, only := range own {
			answers = append(answers, fipsOnlyAnswer(only))
		}
	}
	// The library counts by the worst of them.
	worst := slices.MinFunc(answers, func(a, b machinereport.AnswerInImage) int { return rank(a.PostQuantum) - rank(b.PostQuantum) })
	part.PostQuantum, part.Why, part.RestsOn = worst.PostQuantum, worst.Why, worst.RestsOn
	if slices.ContainsFunc(answers, func(a machinereport.AnswerInImage) bool { return a.Image != "" && a.Why != worst.Why }) {
		part.InImages = answers
		if worst.PostQuantum != machinereport.ReadyYes {
			part.Why = "in some of the images that have it, " + part.Why
		}
	}
}

// fipsOnlyAnswer judges one of them by its FIPS provider.
func fipsOnlyAnswer(only opensslreport.FIPSOnly) machinereport.AnswerInImage {
	why, known := opensslrules.FIPSProviderLacks(only.File, only.Version)
	switch {
	case why == "":
		return machinereport.AnswerInImage{PostQuantum: machinereport.ReadyYes, Why: "supports ML-KEM, by its FIPS provider " + only.Version}
	case !known:
		return machinereport.AnswerInImage{PostQuantum: machinereport.ReadyUnknown, Why: fipsOnlyPhrase + ", " + why}
	}
	return machinereport.AnswerInImage{PostQuantum: machinereport.ReadyNo, Why: fipsOnlyPhrase + ", " + why}
}

// fipsOnlyText describes one for the CBOM.
func fipsOnlyText(only opensslreport.FIPSOnly) string {
	text := "fips"
	if only.Version != "" {
		text += " " + only.Version
	}
	if only.File != "" {
		text += " (" + only.File + ")"
	}
	return text + ", the only provider used, by " + only.Config
}
