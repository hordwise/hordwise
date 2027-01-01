package disk

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/diskreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/policyinfo"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
)

func TestParts(t *testing.T) {
	method := func(kind, detail string, public scalar.Tri) diskreport.UnlockMethod {
		return diskreport.UnlockMethod{Type: kind, Detail: detail, PublicKey: public}
	}
	for name, test := range map[string]struct {
		volume      diskreport.Volume
		answer, why string
	}{
		"a passphrase": {diskreport.Volume{Unlock: []diskreport.UnlockMethod{method("passphrase", "", scalar.No)}},
			machinereport.ReadyYes, "no unlock method uses public-key cryptography"},
		"two Tang servers": {diskreport.Volume{Unlock: []diskreport.UnlockMethod{method("tang", "", scalar.Yes), method("tang", "", scalar.Yes), method("smart card", "", scalar.Yes)}},
			machinereport.ReadyNo, "can be unlocked using public-key cryptography: tang, smart card"},
		"not known": {diskreport.Volume{Unlock: []diskreport.UnlockMethod{method("other", "a", scalar.Unknown), method("other", "a", scalar.Unknown), method("other", "b", scalar.Unknown)}},
			machinereport.ReadyUnknown, "a; b"},
		"known to be exposed, and more": {diskreport.Volume{Unlock: []diskreport.UnlockMethod{method("other", "a", scalar.Unknown), method("tang", "", scalar.Yes)}},
			machinereport.ReadyNo, "can be unlocked using public-key cryptography: tang"},
		"encrypts nothing": {diskreport.Volume{Algorithm: diskreport.NotEncrypted, Primitives: []string{"NULL-cipher"}, Unlock: []diskreport.UnlockMethod{method("passphrase", "", scalar.No)}},
			machinereport.ReadyNo, "its cipher is `NULL`"},
		"not read":     {diskreport.Volume{Unread: "locked"}, machinereport.ReadyUnknown, "locked"},
		"switched off": {diskreport.Volume{Unprotected: true, Unread: "locked"}, machinereport.ReadyNo, "protection is switched off"},
	} {
		test.volume.Format, test.volume.Device = "LUKS2", "/dev/sda3"
		parts := diskParts(&diskreport.Encryption{Volumes: []diskreport.Volume{test.volume}}, judgement.Trust{})
		if len(parts) != 1 || parts[0].PostQuantum != test.answer || !strings.HasPrefix(parts[0].Why, test.why) || parts[0].What != "LUKS2 volume" {
			t.Errorf("%s: %+v", name, parts)
		}
	}
	open := diskParts(&diskreport.Encryption{Volumes: []diskreport.Volume{{Format: "LUKS2", MappedAs: "root"}}}, judgement.Trust{})
	if open[0].What != "LUKS2 volume root" {
		t.Errorf("an open volume: %q", open[0].What)
	}
	if got := diskParts(&diskreport.Encryption{}, judgement.Trust{}); len(got) != 0 {
		t.Errorf("no volumes: %+v", got)
	}
	for _, d := range []*diskreport.Encryption{{NotChecked: "why"}, {DisksNotReadable: 2}} {
		if got := diskParts(d, judgement.Trust{}); len(got) != 1 || got[0].PostQuantum != machinereport.ReadyUnknown || got[0].Why == "" {
			t.Errorf("%+v: %+v", d, got)
		}
	}
}

// TestPostQuantumUnlock: a method that needs ML-KEM as well leaves a volume ready, unless
// another method does not, or the policy file does not trust one that is used.
func TestPostQuantumUnlock(t *testing.T) {
	with := func(primitives ...string) diskreport.UnlockMethod {
		return diskreport.UnlockMethod{Type: "network unlock", PublicKey: scalar.Yes, Primitives: primitives}
	}
	no512 := judgement.NewTrust([]policyinfo.Untrusted{{Name: "ML-KEM-512"}})
	for name, test := range map[string]struct {
		unlock []diskreport.UnlockMethod
		trust  judgement.Trust
		answer string
		why    string
	}{
		"ML-KEM":               {[]diskreport.UnlockMethod{with("P-521", "ML-KEM-768"), with("P-521", "ML-KEM-768")}, judgement.Trust{}, machinereport.ReadyYes, "is post-quantum: network unlock"},
		"and a classical one":  {[]diskreport.UnlockMethod{with("P-521", "ML-KEM-768"), with("P-521")}, judgement.Trust{}, machinereport.ReadyNo, "can be unlocked using public-key cryptography: network unlock"},
		"and one not known":    {[]diskreport.UnlockMethod{with("P-521", "ML-KEM-768"), {Detail: "a", PublicKey: scalar.Unknown}}, judgement.Trust{}, machinereport.ReadyUnknown, "a"},
		"another is refused":   {[]diskreport.UnlockMethod{with("P-521", "ML-KEM-768")}, no512, machinereport.ReadyYes, "is post-quantum"},
		"one of two refused":   {[]diskreport.UnlockMethod{with("P-521", "ML-KEM-512"), with("P-521", "ML-KEM-768")}, no512, machinereport.ReadyNo, "but ML-KEM-512"},
		"a passphrase, no KEM": {[]diskreport.UnlockMethod{{PublicKey: scalar.No}}, no512, machinereport.ReadyYes, "no unlock method"},
	} {
		part := diskParts(&diskreport.Encryption{Volumes: []diskreport.Volume{{Format: "LUKS2", Unlock: test.unlock}}}, test.trust)[0]
		part.ApplyTrust(test.trust)
		if part.PostQuantum != test.answer || !strings.Contains(part.Why, test.why) {
			t.Errorf("%s: %s, %s", name, part.PostQuantum, part.Why)
		}
	}
}
