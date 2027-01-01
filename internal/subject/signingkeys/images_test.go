package signingkeys

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/signingreport"
)

// TestImagePolicySentences checks what the report says of the images a policy has no key for.
func TestImagePolicySentences(t *testing.T) {
	const file = "/etc/containers/policy.json"
	keyFor := func(registry string) []signingreport.ImageKey {
		return []signingreport.ImageKey{{TrustedBy: []signingreport.ImageKeySource{{Policy: file, Registries: []string{registry}}}}}
	}
	for _, test := range []struct {
		name   string
		policy signingreport.ImagePolicy
		keys   []signingreport.ImageKey
		want   string
	}{
		{"accepts all", signingreport.ImagePolicy{OtherRegistries: signingreport.ImagesUnsigned}, nil,
			"The settings in " + file + " accept images from every registry without checking for a signature."},
		{"one needs a signature", signingreport.ImagePolicy{OtherRegistries: signingreport.ImagesUnsigned}, keyFor("a.example"),
			"The settings in " + file + " accept images from every other registry without checking for a signature."},
		{"all need a signature", signingreport.ImagePolicy{OtherRegistries: signingreport.ImagesSigned}, keyFor(signingreport.OtherRegistries), ""},
		{"accepts others, refuses one", signingreport.ImagePolicy{OtherRegistries: signingreport.ImagesUnsigned,
			UnsignedRegistries: []string{"open.example"}, RefusedRegistries: []string{"never.example"}}, nil,
			"The settings in " + file + " accept images from every other registry without checking for a signature." +
				"|The settings in " + file + " refuse images from never.example."},
		{"refuses others, accepts two", signingreport.ImagePolicy{OtherRegistries: signingreport.ImagesRefused,
			UnsignedRegistries: []string{"b.example", "c.example"}, RefusedRegistries: []string{"never.example"}}, nil,
			"The settings in " + file + " refuse images from every other registry." +
				"|The settings in " + file + " accept images from b.example, c.example without checking for a signature."},
		{"a user's", signingreport.ImagePolicy{User: "ann", OtherRegistries: signingreport.ImagesRefused}, nil,
			"The user ann's own settings, in " + file + ", refuse images from every registry."},
		{"not read", signingreport.ImagePolicy{NotRead: "unexpected end of JSON input"}, nil,
			"The settings in " + file + " could not be read (unexpected end of JSON input)."},
	} {
		test.policy.File = file
		if got := strings.Join(imagePolicySentences(test.policy, test.keys), "|"); got != test.want {
			t.Errorf("%s:\n got %s\nwant %s", test.name, got, test.want)
		}
	}
}
