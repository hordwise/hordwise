package schannel_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/subject/list"
	"github.com/hordwise/hordwise/internal/subject/schannel"
)

// TestReady: SChannel is ready if an ML-KEM group is switched on, and TLS 1.3
// with it: no older version can use the group. The verdicts follow, as classical
// key exchange is a fallback only where there is something better.
func TestReady(t *testing.T) {
	const on, off = windowsreport.StatusEnabled, windowsreport.StatusDisabled
	group := func(name, status string, primitives ...string) windowsreport.SChannelEntry {
		return windowsreport.SChannelEntry{Name: name, Status: status, Primitives: primitives}
	}
	x25519 := group("x25519", on, "X25519")
	pq := func(status string) windowsreport.SChannelEntry {
		return group("X25519MLKEM768", status, "X25519", "ML-KEM-768")
	}
	second := group("SecP384r1MLKEM1024", on, "P-384", "ML-KEM-1024")
	version := func(name, server, client string) []windowsreport.SChannelEntry {
		primitives := []string{strings.Replace(name, " ", "-", 1)}
		return []windowsreport.SChannelEntry{{Name: name, Side: "server", Status: server, Primitives: primitives}, {Name: name, Side: "client", Status: client, Primitives: primitives}}
	}
	for name, c := range map[string]struct {
		groups     []windowsreport.SChannelEntry
		tls13      []windowsreport.SChannelEntry
		answer     string
		says       string
		bySettings bool
		restsOn    []string
		classical  string // the verdict on x25519 and TLS 1.2
	}{
		"on":                        {[]windowsreport.SChannelEntry{pq(on), x25519}, version("TLS 1.3", on, on), machinereport.ReadyYes, "X25519MLKEM768 is enabled", false, []string{"ML-KEM-768"}, judgement.NotPreferred},
		"two on, the first named":   {[]windowsreport.SChannelEntry{pq(on), second, x25519}, version("TLS 1.3", on, on), machinereport.ReadyYes, "X25519MLKEM768 is enabled", false, []string{"ML-KEM-768", "ML-KEM-1024"}, judgement.NotPreferred},
		"one off, then one on":      {[]windowsreport.SChannelEntry{pq(off), second, x25519}, version("TLS 1.3", on, on), machinereport.ReadyYes, "SecP384r1MLKEM1024 is enabled", false, []string{"ML-KEM-1024"}, judgement.NotPreferred},
		"one on, then one off":      {[]windowsreport.SChannelEntry{second, pq(off), x25519}, version("TLS 1.3", on, on), machinereport.ReadyYes, "SecP384r1MLKEM1024 is enabled", false, []string{"ML-KEM-1024"}, judgement.NotPreferred},
		"off":                       {[]windowsreport.SChannelEntry{pq(off), x25519}, version("TLS 1.3", on, on), machinereport.ReadyNo, "are not enabled. X25519MLKEM768 is disabled", true, nil, judgement.NonCompliant},
		"none":                      {[]windowsreport.SChannelEntry{x25519}, version("TLS 1.3", on, on), machinereport.ReadyNo, "no ML-KEM group", false, nil, judgement.NonCompliant},
		"on, TLS 1.3 off":           {[]windowsreport.SChannelEntry{pq(on), x25519}, version("TLS 1.3", off, off), machinereport.ReadyNo, "need TLS 1.3, which is disabled for servers and clients", true, nil, judgement.NonCompliant},
		"on, TLS 1.3 off for one":   {[]windowsreport.SChannelEntry{pq(on), x25519}, version("TLS 1.3", off, on), machinereport.ReadyNo, "which is disabled for servers", true, nil, judgement.NonCompliant},
		"on, TLS 1.3 only if asked": {[]windowsreport.SChannelEntry{pq(on), x25519}, version("TLS 1.3", on, windowsreport.StatusOnRequest), machinereport.ReadyNo, "which is used by clients only if an application asks for it", true, nil, judgement.NonCompliant},
		"none, and TLS 1.3 off":     {[]windowsreport.SChannelEntry{x25519}, version("TLS 1.3", off, off), machinereport.ReadyNo, "no ML-KEM group", false, nil, judgement.NonCompliant},
	} {
		report := &machinereport.Report{SChannel: &windowsreport.SChannel{WindowsBuild: 26100, Protocols: append(version("TLS 1.2", on, on), c.tls13...), Groups: c.groups}}
		part := schannel.Subject{}.Stacks(report)[0]
		if part.PostQuantum != c.answer || !strings.Contains(part.Why, c.says) || part.BySettings != c.bySettings {
			t.Errorf("%s: %s, by settings %v (%s)", name, part.PostQuantum, part.BySettings, part.Why)
		}
		if c.answer == machinereport.ReadyYes && !slices.Equal(part.RestsOn, c.restsOn) {
			t.Errorf("%s: rests on %q, want %q", name, part.RestsOn, c.restsOn)
		}
		verdicts := policy.Default(list.All()).JudgeHost(report)
		for item, got := range map[string]judgement.Verdict{
			"x25519":  verdicts.Of(windowsreport.PartSChannelGroup, "x25519"),
			"TLS 1.2": verdicts.Of(windowsreport.PartSChannelProtocol, windowsreport.ProtocolSideItem("TLS 1.2", "client")),
		} {
			if got.Classification != c.classical {
				t.Errorf("%s: %s is %s, want %s", name, item, got.Classification, c.classical)
			}
		}
	}
}

// TestDTLS12: Windows has no DTLS 1.3, so DTLS 1.2 is no fallback there. The standard policy
// accepts it, with that as the reason, whether or not there is post-quantum TLS 1.3, and the
// strict policy does not. DTLS 1.0, which DTLS 1.2 can replace, fails in both.
func TestDTLS12(t *testing.T) {
	report := &machinereport.Report{SChannel: &windowsreport.SChannel{Protocols: []windowsreport.SChannelEntry{
		{Name: "DTLS 1.0", Side: "server", Status: windowsreport.StatusEnabled, Primitives: []string{"DTLS-1.0"}},
		{Name: "DTLS 1.2", Side: "server", Status: windowsreport.StatusEnabled, Primitives: []string{"DTLS-1.2"}}}}}
	pq := []windowsreport.SChannelEntry{{Name: "X25519MLKEM768", Status: windowsreport.StatusEnabled, Primitives: []string{"X25519", "ML-KEM-768"}}}
	for _, groups := range [][]windowsreport.SChannelEntry{nil, pq} {
		report.SChannel.Groups = groups
		for name, want := range map[string]string{policy.Standard: judgement.NotPreferred, policy.Strict: judgement.NonCompliant} {
			verdicts := policy.BuiltIn(name, list.All()).JudgeHost(report)
			of := func(version string) judgement.Verdict {
				return verdicts.Of(windowsreport.PartSChannelProtocol, windowsreport.ProtocolSideItem(version, "server"))
			}
			if got := of("DTLS 1.2"); got.Classification != want || !strings.Contains(got.Reason(), "no post-quantum key establishment") || strings.Contains(got.Reason(), "fallback") {
				t.Errorf("%s: DTLS 1.2 is %s (%s), want %s", name, got.Classification, got.Reason(), want)
			}
			if got := of("DTLS 1.0"); got.Classification != judgement.NonCompliant {
				t.Errorf("%s: DTLS 1.0 is %s", name, got.Classification)
			}
		}
	}
}
