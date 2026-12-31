package libraries

import (
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/cryptopolicyreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensslreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
)

// The answers of an OpenSSL that has a provider switched on. The first ones are as real
// handshakes went in December 2026 (see providers.go).
func TestAnswerByProvider(t *testing.T) {
	const yes, no, unknown = machinereport.ReadyYes, machinereport.ReadyNo, machinereport.ReadyUnknown
	const file = "/usr/lib64/ossl-modules/oqsprovider.so"
	with := func(settings ...string) opensslreport.AddedProvider {
		return opensslreport.AddedProvider{Provider: "oqsprovider", File: file, HasMLKEM: true, Config: "/etc/ssl/openssl.cnf", Settings: settings}
	}
	changed := func(added opensslreport.AddedProvider, change func(*opensslreport.AddedProvider)) opensslreport.AddedProvider {
		change(&added)
		return added
	}
	noFile := func(a *opensslreport.AddedProvider) { a.File, a.HasMLKEM = "", false }
	noMLKEM := func(a *opensslreport.AddedProvider) { a.HasMLKEM = false }
	usesPolicy := func(a *opensslreport.AddedProvider) { a.UsesCryptoPolicy = true }
	for _, test := range []struct {
		name, version string
		added         []opensslreport.AddedProvider
		groups        []string // of the machine's crypto policy, nil for no policy
		answer, why   string
	}{
		{"none switched on", "3.4.0", nil, nil, no, "no ML-KEM before OpenSSL 3.5"},
		{"asked for", "3.4.0", []opensslreport.AddedProvider{with("Groups = X25519MLKEM768:x25519")}, nil, yes, "with the provider `oqsprovider`"},
		{"by the older name", "3.0.13", []opensslreport.AddedProvider{with("Curves = x25519:mlkem768")}, nil, yes, "supports ML-KEM"},
		{"not asked for", "3.4.0", []opensslreport.AddedProvider{with()}, nil, no, "To reduce this risk: put `Groups = X25519MLKEM768:X25519` in the section that `system_default` names in `/etc/ssl/openssl.cnf`"},
		{"others asked for", "3.4.0", []opensslreport.AddedProvider{with("Groups = x25519")}, nil, no, "only when a setting asks for it"},
		{"a question mark", "3.4.0", []opensslreport.AddedProvider{with("Groups = ?X25519MLKEM768:x25519")}, nil, yes, "supports ML-KEM"},
		{"before it was known", "3.0.13", []opensslreport.AddedProvider{with("Groups = ?X25519MLKEM768:x25519")}, nil, no, "only when a setting asks for it"},
		{"the library's own list", "3.4.0", []opensslreport.AddedProvider{with("Groups = DEFAULT")}, nil, no, "only when a setting asks for it"},
		{"a variable", "3.4.0", []opensslreport.AddedProvider{with("Groups = $ENV::DEFAULT_GROUPS")}, nil, unknown, "takes the groups from a variable"},
		{"file not found", "3.4.0", []opensslreport.AddedProvider{changed(with("Groups = mlkem768"), noFile)}, nil, unknown, "file was not found"},
		{"not found, nor asked for", "3.4.0", []opensslreport.AddedProvider{changed(with(), noFile)}, nil, no, "no ML-KEM before OpenSSL 3.5"},
		{"another provider", "3.4.0", []opensslreport.AddedProvider{changed(with(), noMLKEM)}, nil, no, "no ML-KEM before OpenSSL 3.5"},
		{"another beside it", "3.4.0", []opensslreport.AddedProvider{changed(with("Groups = mlkem768"), noMLKEM), with("Groups = mlkem768")}, nil, yes, "supports ML-KEM"},
		{"the crypto policy asks", "3.2.2", []opensslreport.AddedProvider{changed(with(), usesPolicy)}, []string{"X25519MLKEM768", "X25519"}, yes, "supports ML-KEM"},
		{"the crypto policy does not", "3.2.2", []opensslreport.AddedProvider{changed(with(), usesPolicy)}, []string{"X25519"}, no, "only when a setting asks for it"},
		{"it is not read", "3.2.2", []opensslreport.AddedProvider{with()}, []string{"X25519MLKEM768"}, no, "only when a setting asks for it"},
	} {
		const path = "/usr/lib64/libcrypto.so.3"
		report := &machinereport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", UpstreamVersion: test.version, Path: path, FoundBy: "library folder"}}}
		for _, added := range test.added {
			added.Library = path
			report.OpenSSLProviders = append(report.OpenSSLProviders, added)
		}
		if test.groups != nil {
			report.CryptoPolicy = &cryptopolicyreport.Policy{Name: "DEFAULT"}
			for _, group := range test.groups {
				algorithm := settingreport.Algorithm{Name: group}
				if group == "X25519MLKEM768" {
					algorithm.Primitives = []string{"ML-KEM-768"}
				}
				report.CryptoPolicy.TLSGroups = append(report.CryptoPolicy.TLSGroups, algorithm)
			}
		}
		parts := (Finder{}).Stacks(report)
		if len(parts) != 1 || parts[0].PostQuantum != test.answer || !strings.Contains(parts[0].Why, test.why) {
			t.Errorf("%s: %+v", test.name, parts)
		}
		if got := parts[0].BySettings; got != (test.answer == no && !strings.Contains(test.why, "before")) {
			t.Errorf("%s: by settings %v", test.name, got)
		}
	}
}

// Where only the algorithms named count: a policy file can trust some sizes alone.
func TestProviderRestsOnTheSizesNamed(t *testing.T) {
	if got := sizesNamed("x25519:p521_mlkem1024:X25519MLKEM768"); !slices.Equal(got, []string{"ML-KEM-768", "ML-KEM-1024"}) {
		t.Errorf("%v", got)
	}
}

// In FIPS mode an OpenSSL that uses its FIPS provider takes nothing from another.
func TestProviderInFIPSMode(t *testing.T) {
	report := &machinereport.Report{
		Libraries:        []softwarereport.Library{{Name: "OpenSSL", UpstreamVersion: "3.2.2", Path: "/l", FoundBy: "library folder", FollowsFIPSMode: true}},
		OpenSSLProviders: []opensslreport.AddedProvider{{Library: "/l", Provider: "oqsprovider", File: "/f", HasMLKEM: true, Settings: []string{"Groups = mlkem768"}}}}
	report.FIPSMode = scalar.Yes
	if parts := (Finder{}).Stacks(report); parts[0].PostQuantum != machinereport.ReadyNo {
		t.Errorf("%+v", parts)
	}
}

// Two images share the library, and each has settings of its own.
func TestProviderInImages(t *testing.T) {
	base, top := opensslreport.ProviderImage{Name: "base", Layers: []string{baseLayer}}, opensslreport.ProviderImage{Name: "top", Layers: []string{baseLayer, topLayer}}
	entry := func(settings []string, images ...opensslreport.ProviderImage) opensslreport.AddedProvider {
		return opensslreport.AddedProvider{Provider: "oqsprovider", File: "/f", HasMLKEM: true, Config: "/etc/ssl/openssl.cnf", Settings: settings, Images: images}
	}
	asks := []string{"Groups = X25519MLKEM768"}
	for _, test := range []struct {
		name                string
		added               []opensslreport.AddedProvider
		answer, why, images string
	}{
		{"both", []opensslreport.AddedProvider{entry(asks, base, top)}, "yes", "supports ML-KEM", ""},
		{"one", []opensslreport.AddedProvider{entry(asks, top)}, "no", "some of the images that have it add a provider", "no yes"},
		{"one does not ask", []opensslreport.AddedProvider{entry(nil, base), entry(asks, top)}, "no", "in some of the images that have it none does", "no yes"},
		{"neither asks", []opensslreport.AddedProvider{entry(nil, base, top)}, "no", "names in `/etc/ssl/openssl.cnf`", ""},
	} {
		report := imageReport("/usr/lib")
		library := &report.Libraries[0]
		library.Name, library.UpstreamVersion, library.Path = "OpenSSL", "3.4.0", baseLayer+"/usr/lib/libcrypto.so.3"
		library.Capabilities = nil
		report.ReadinessFacts.Images[0].Name, report.ReadinessFacts.Images[1].Name = "base", "top"
		for _, added := range test.added {
			added.Library = library.Path
			report.OpenSSLProviders = append(report.OpenSSLProviders, added)
		}
		part := (Finder{}).Stacks(report)[0]
		answers := []string{}
		for _, a := range part.InImages {
			answers = append(answers, a.PostQuantum)
		}
		if part.PostQuantum != test.answer || !strings.Contains(part.Why, test.why) || strings.Join(answers, " ") != test.images {
			t.Errorf("%s: %+v", test.name, part)
		}
	}
}

func TestProviderText(t *testing.T) {
	added := opensslreport.AddedProvider{Provider: "oqsprovider", Config: "/etc/ssl/openssl.cnf"}
	if got := providerText(added); got != "oqsprovider, switched on in /etc/ssl/openssl.cnf" {
		t.Error(got)
	}
	added.File, added.Settings = "/m/oqsprovider.so", []string{"MinProtocol = TLSv1.2", "Groups = mlkem768"}
	if got := providerText(added); got != "oqsprovider (/m/oqsprovider.so), switched on in /etc/ssl/openssl.cnf; Groups = mlkem768" {
		t.Error(got)
	}
}
