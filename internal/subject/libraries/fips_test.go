package libraries

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensslreport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
)

// An OpenSSL 3.5 that its openssl.cnf leaves only a FIPS provider, on a machine that is not
// in FIPS mode: the provider's version decides. As real handshakes went (see fips.go).
func TestAnswerByFIPSOnly(t *testing.T) {
	const path = "/usr/lib64/libcrypto.so.3"
	for _, test := range []struct {
		name        string
		only        []opensslreport.FIPSOnly
		answer, why string
	}{
		{"not so", []opensslreport.FIPSOnly{}, "yes", "supports ML-KEM"},
		{"another OpenSSL's", []opensslreport.FIPSOnly{{Library: "/other", File: "/f", Version: "3.1.2"}}, "yes", "supports ML-KEM"},
		{"an old one", []opensslreport.FIPSOnly{{Library: path, File: "/f", Version: "3.1.2"}}, "no", fipsOnlyPhrase + ", and 3.1.2 has no ML-KEM (added in 3.5)"},
		{"a new one", []opensslreport.FIPSOnly{{Library: path, File: "/f", Version: "3.5.4"}}, "yes", "supports ML-KEM, by its FIPS provider 3.5.4"},
		{"no version", []opensslreport.FIPSOnly{{Library: path, File: "/f"}}, "unknown", fipsOnlyPhrase + ", whose version is not known"},
		{"no file", []opensslreport.FIPSOnly{{Library: path}}, "unknown", fipsOnlyPhrase + ", whose file was not found"},
	} {
		report := &machinereport.Report{OpenSSLFIPSOnly: test.only,
			Libraries: []softwarereport.Library{{Name: "OpenSSL", UpstreamVersion: "3.5.4", Path: path, FoundBy: "library folder", Capabilities: []string{catalogue.MLKEM}}}}
		if part := (Finder{}).Stacks(report)[0]; part.PostQuantum != test.answer || part.Why != test.why {
			t.Errorf("%s: %s, %s", test.name, part.PostQuantum, part.Why)
		}
	}
}

// Two images share the library, and each has an openssl.cnf of its own.
func TestFIPSOnlyInImages(t *testing.T) {
	base, top := opensslreport.ProviderImage{Name: "base", Layers: []string{baseLayer}}, opensslreport.ProviderImage{Name: "top", Layers: []string{baseLayer, topLayer}}
	entry := func(version string, images ...opensslreport.ProviderImage) opensslreport.FIPSOnly {
		return opensslreport.FIPSOnly{File: "/f", Version: version, Images: images}
	}
	for _, test := range []struct {
		name                string
		only                []opensslreport.FIPSOnly
		answer, why, images string
	}{
		{"both", []opensslreport.FIPSOnly{entry("3.1.2", base, top)}, "no", fipsOnlyPhrase, ""},
		{"one", []opensslreport.FIPSOnly{entry("3.1.2", top)}, "no", "in some of the images that have it, " + fipsOnlyPhrase, "yes no"},
		{"one, with a new provider", []opensslreport.FIPSOnly{entry("3.5.4", top)}, "yes", "supports ML-KEM", "yes yes"},
		{"each its own", []opensslreport.FIPSOnly{entry("3.1.2", base), entry("3.5.4", top)}, "no", "in some of the images", "no yes"},
	} {
		report := imageReport("/usr/lib")
		library := &report.Libraries[0]
		library.Name, library.UpstreamVersion, library.Path, library.Capabilities = "OpenSSL", "3.5.4", baseLayer+"/usr/lib/libcrypto.so.3", []string{catalogue.MLKEM}
		report.ContainerCryptoPolicies = nil
		report.ReadinessFacts.Images[0].Name, report.ReadinessFacts.Images[1].Name = "base", "top"
		for _, only := range test.only {
			only.Library = library.Path
			report.OpenSSLFIPSOnly = append(report.OpenSSLFIPSOnly, only)
		}
		part := (Finder{}).Stacks(report)[0]
		answers := []string{}
		for _, a := range part.InImages {
			answers = append(answers, a.PostQuantum)
		}
		if part.PostQuantum != test.answer || !strings.HasPrefix(part.Why, test.why) || strings.Join(answers, " ") != test.images {
			t.Errorf("%s: %+v", test.name, part)
		}
	}
}

func TestFIPSOnlyText(t *testing.T) {
	only := opensslreport.FIPSOnly{Config: "/etc/ssl/openssl.cnf"}
	if got := fipsOnlyText(only); got != "fips, the only provider used, by /etc/ssl/openssl.cnf" {
		t.Error(got)
	}
	only.File, only.Version = "/m/fips.so", "3.1.2"
	if got := fipsOnlyText(only); got != "fips 3.1.2 (/m/fips.so), the only provider used, by /etc/ssl/openssl.cnf" {
		t.Error(got)
	}
}
