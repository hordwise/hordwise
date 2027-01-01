package cbom

import (
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/signingreport"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// imageSigning is a machine's image-signing settings: a Sigstore key that is used for two
// things, an authority, and a key that could not be read.
func imageSigning() *signingreport.ImageSigning {
	source := func(file string) []signingreport.ImageKeySource {
		return []signingreport.ImageKeySource{{File: file, Policy: "/etc/containers/policy.json", Registries: []string{"a.example"}}}
	}
	return &signingreport.ImageSigning{
		Policies: []signingreport.ImagePolicy{{File: "/etc/containers/policy.json", OtherRegistries: signingreport.ImagesRefused,
			UnsignedRegistries: []string{"open.example"}}},
		Keys: []signingreport.ImageKey{
			{Use: signingreport.UseImages, Algorithm: "ECDSA", Bits: 256, Curve: "P-256", Fingerprint: "ab12", TrustedBy: source("/keys/a.pub")},
			{Use: signingreport.UseLog, Algorithm: "ECDSA", Bits: 256, Curve: "P-256", Fingerprint: "ab12", TrustedBy: source("/keys/log.pub")},
			{Use: signingreport.UseAuthority, Algorithm: "RSA", Bits: 4096, Fingerprint: strings.Repeat("c", 64), Name: "CN=Images",
				Certificate: &signingreport.ImageAuthority{Issuer: "CN=Images", SignatureAlgorithm: "SHA256-RSA"}, TrustedBy: source("/keys/ca.pem")},
			{Use: signingreport.UseImages, NotRead: "the file is missing", TrustedBy: source("/keys/gone.pub")},
		},
	}
}

// TestImageKeys: each image-signing key is a component with its file, and the machine says what
// it is for. One key with two uses is one component.
func TestImageKeys(t *testing.T) {
	bom := BuildHost(list.All(), &machinereport.Report{Machine: machinereport.Machine{HostName: "web01", OS: "linux"}, ImageSigning: imageSigning()})
	byRef := map[string]Component{}
	for _, c := range bom.Components {
		if _, twice := byRef[c.BOMRef]; twice {
			t.Errorf("%s is there twice", c.BOMRef)
		}
		byRef[c.BOMRef] = c
	}
	for ref, want := range map[string][]string{
		"image-signing-key:ab12":                 {"/keys/a.pub", "/keys/log.pub"},
		"certificate:" + strings.Repeat("c", 64): {"/keys/ca.pem"},
	} {
		if got := placesOf(byRef[ref]); !slices.Equal(got, want) {
			t.Errorf("%s is at %q, want %q", ref, got, want)
		}
	}
	got := []string{}
	for _, p := range bom.Metadata.Component.Properties {
		if strings.HasPrefix(p.Name, "hordwise:image-signing") {
			got = append(got, p.Value)
		}
	}
	want := []string{
		"/etc/containers/policy.json: images from other registries: refused; accepted unsigned from open.example",
		"image-signing-key:ab12: image signatures: key in /keys/a.pub (for a.example)",
		"image-signing-key:ab12: log of signatures: key in /keys/log.pub (for a.example)",
		"certificate:" + strings.Repeat("c", 64) + ": certificate authority: key in /keys/ca.pem (for a.example)",
		"image signatures: key in /keys/gone.pub (for a.example); kind of key not known: the file is missing",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the machine says:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestImageKeysAreShared: in the CBOM of several machines, those that trust one key depend on
// one component.
func TestImageKeysAreShared(t *testing.T) {
	records := []results.Record{}
	for _, host := range []string{"a", "b"} {
		records = append(records, machineRecord(host, machinereport.Report{ImageSigning: imageSigning()}))
	}
	_, dependsOn, _ := environmentParts(t, BuildEnvironment(list.All(), nil, nil, records, nil, "r.jsonl"))
	for _, host := range []string{"a", "b"} {
		if !slices.Contains(dependsOn["machine:machine="+host], "image-signing-key:ab12") {
			t.Errorf("%s depends on %v", host, dependsOn["machine:machine="+host])
		}
	}
}
