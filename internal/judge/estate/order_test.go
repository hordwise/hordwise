package estate

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/policyinfo"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// TestCombine has every pair of answers: how a machine's TLS, SSH and VPN
// answers become one.
func TestCombine(t *testing.T) {
	for _, c := range []struct{ a, b, want string }{
		{Yes, Yes, Yes}, {Yes, No, Partly}, {Yes, Unknown, Unknown}, {Yes, Partly, Partly}, {Yes, None, Yes},
		{No, No, No}, {No, Unknown, No}, {No, Partly, Partly}, {No, None, No},
		{Unknown, Unknown, Unknown}, {Unknown, Partly, Partly}, {Unknown, None, Unknown},
		{Partly, None, Partly}, {None, None, None}, {"", "", None}, {"", Yes, Yes},
	} {
		if got, back := combine(c.a, c.b), combine(c.b, c.a); got != c.want || back != c.want {
			t.Errorf("%q and %q: %q, the other way round %q, want %q", c.a, c.b, got, back, c.want)
		}
	}
}

// TestWorstFirst: by key exchange, then overall, then name in any case, with its numbers in order.
func TestWorstFirst(t *testing.T) {
	item := func(name, keyEstablishment, overall string) Item {
		return Item{Name: name, Summary: judgement.Summary{KeyEstablishment: judgement.Line{State: keyEstablishment}, Status: judgement.Line{State: overall}}}
	}
	want := []Item{
		item("z", judgement.NoPQ, judgement.KeyEstablishmentNotReady),
		item("y", judgement.EncryptionOptional, judgement.KeyEstablishmentNotReady),
		item("x", judgement.ClassicalPreferred, judgement.KeyEstablishmentNotReady),
		item("w", judgement.Unknown, judgement.Unknown),
		item("v", judgement.PQWithFallback, judgement.CertificateNotReady),
		item("a", judgement.PQWithFallback, judgement.Ready),
		item("B", judgement.PQWithFallback, judgement.Ready),
		item("c", judgement.PQWithFallback, judgement.Ready),
		item("192.0.2.9:443", judgement.PQOnly, judgement.Ready),
		item("192.0.2.10:22", judgement.PQOnly, judgement.Ready),
		item("a", judgement.NoneFound, judgement.NoneFound),
	}
	got := slices.Clone(want)
	slices.Reverse(got)
	worstFirst(got)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	if counts := CountWords(got, OverallWords, OverallOf); !reflect.DeepEqual(counts, []int{3, 1, 1, 5, 0, 1}) {
		t.Errorf("the overall counts are %v", counts)
	}
	if counts := CountWords(got, KeyEstablishmentWords, KeyEstablishmentOf); !reflect.DeepEqual(counts, []int{1, 1, 1, 1, 4, 2, 0}) {
		t.Errorf("the key establishment counts are %v", counts)
	}
}

// TestEveryListIsWorstFirst: servers, clients, machines and images alike.
func TestEveryListIsWorstFirst(t *testing.T) {
	image := func(name, tls string) machinereport.ImageReadiness {
		return machinereport.ImageReadiness{Name: name, Answers: machinereport.NewAnswers(machinereport.AnswerTLS, tls), Parts: []machinereport.PQPart{
			{Protocol: machinereport.AnswerTLS, What: "OpenSSL", PostQuantum: tls, Why: "tried", Path: "/lib/libssl.so"}}}
	}
	host := func(name, tls string, images ...machinereport.ImageReadiness) results.Record {
		return results.Record{Kind: results.KindMachine, MachineID: name, Machine: &machinereport.Report{Machine: machinereport.Machine{HostName: name},
			PQReadiness: &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, tls), Images: images}}}
	}
	client := func(address, group, primitive string) results.Record {
		return results.Record{Kind: results.KindClient, Client: &netreport.Client{Client: netreport.ClientAddress{IPAddress: address}, Protocol: netreport.ProtocolTLS,
			TLS: &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{{Name: group, Primitives: []string{primitive}}}}}}
	}
	report := Build(list.All(),
		[]results.Record{server("a.example", "", netreport.Service{TLS: tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768")}), server("b.example", "", netreport.Service{TLS: tlsReport("TLS 1.2", "", "")})},
		[]results.Record{client("192.0.2.1", "X25519MLKEM768", "ML-KEM-768"), client("192.0.2.2", "x25519", "X25519")},
		[]results.Record{host("a", machinereport.ReadyYes, image("a", machinereport.ReadyYes), image("b", machinereport.ReadyNo)), host("b", machinereport.ReadyNo)}, nil, "r")
	for name, items := range map[string][]Item{"servers": report.Services, "clients": report.Clients, "machines": report.Machines, "images": report.Images} {
		if len(items) != 2 || items[0].KeyEstablishment() != judgement.NoPQ || items[1].Answer != Yes {
			t.Errorf("%s: %+v", name, items)
		}
	}
	if got := report.Images[0]; !strings.Contains(fmt.Sprint(got.Reasons), "OpenSSL (TLS): tried (/lib/libssl.so)") || got.Machine != "a" || report.MachineNumber(got) != 2 {
		t.Errorf("the image: %+v", got)
	}
}

// TestMachineReasons: what is in use comes first, and each reason says who uses
// the software and where it is.
func TestMachineReasons(t *testing.T) {
	part := func(name, use string) machinereport.PQPart {
		return machinereport.PQPart{Protocol: machinereport.AnswerTLS, What: name, PostQuantum: machinereport.ReadyNo, Why: "too old", Path: "/lib/" + name, Use: use, Programs: []string{"prog"}}
	}
	inside := part("e", "")
	inside.In = "a container"
	aside := machinereport.PQPart{Protocol: machinereport.AnswerDisk, What: "LUKS", PostQuantum: machinereport.ReadyYes, Why: "no public key"}
	record := results.Record{Kind: results.KindMachine, Machine: &machinereport.Report{Machine: machinereport.Machine{HostName: "box"},
		Running: &machinereport.RunningPrograms{Complete: true},
		PQReadiness: &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, machinereport.ReadyNo),
			Parts: []machinereport.PQPart{part("d", machinereport.UseNotSeen), inside, part("c", machinereport.UseLinked), part("b", machinereport.UseRunning), part("a", machinereport.UseListening), aside}}}}
	want := []Line{
		{Text: "a (TLS, used by prog): too old", Paths: []string{"/lib/a"}},
		{Text: "b (TLS, used by prog): too old", Paths: []string{"/lib/b"}},
		{Text: "c (TLS, no running program uses it, but prog links to it): too old", Paths: []string{"/lib/c"}},
		{Text: "e (TLS): too old", Paths: []string{"/lib/e in a container"}},
		{Text: "d (TLS, on disk, not running): too old", Paths: []string{"/lib/d"}},
	}
	if got := Build(list.All(), nil, nil, []results.Record{record}, nil, "r").Machines[0].Reasons; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}

	// Ready: what makes it so is the reason, but not a disk, which counts
	// towards nothing.
	record.Machine.PQReadiness.Answers = machinereport.NewAnswers(machinereport.AnswerTLS, machinereport.ReadyYes)
	good := part("a", machinereport.UseRunning)
	good.PostQuantum, good.Why = machinereport.ReadyYes, "has ML-KEM"
	record.Machine.PQReadiness.Parts = []machinereport.PQPart{good, aside}
	if got := Build(list.All(), nil, nil, []results.Record{record}, nil, "r").Machines[0].Reasons; len(got) != 1 || !strings.Contains(got[0].Text, "has ML-KEM") {
		t.Errorf("a ready machine: %q", got)
	}
}

// TestJudgedWith: the policy and what it does not trust come from whichever
// kind of record there is.
func TestJudgedWith(t *testing.T) {
	info := &policyinfo.Info{Name: "mine"}
	trust := judgement.NewTrust([]policyinfo.Untrusted{{Name: "lattice", Reason: "weakened"}})
	verdicts := &judgement.Verdicts{Policy: info}
	for name, record := range map[string]results.Record{
		"server": {Kind: results.KindService, SavedAt: time.Now(), Service: &netreport.Service{Trust: trust, Verdicts: verdicts}},
		"client": {Kind: results.KindClient, SavedAt: time.Now(), Client: &netreport.Client{Trust: trust, Verdicts: verdicts}},
		"host":   {Kind: results.KindMachine, SavedAt: time.Now(), Machine: &machinereport.Report{Trust: trust, PQReadiness: &machinereport.PQReadiness{}, Verdicts: &judgement.Report{Policy: info}}},
	} {
		one := map[string][]results.Record{name: {record}}
		report := Build(list.All(), one["server"], one["client"], one["host"], nil, "r")
		if report.Policy != info || len(report.DoNotTrust) != 1 {
			t.Errorf("%s: policy %v, not trusted %v", name, report.Policy, report.DoNotTrust)
		}
	}
	// One that was not judged is passed over.
	unjudged := results.Record{Kind: results.KindService, Service: &netreport.Service{}}
	client := results.Record{Kind: results.KindClient, Client: &netreport.Client{Verdicts: verdicts}}
	if got := Build(list.All(), []results.Record{unjudged}, []results.Record{client}, nil, nil, "r").Policy; got != info {
		t.Errorf("after a record with no verdicts: %v", got)
	}
}

// TestNotApplicable: a service with no public-key cryptography is counted apart, last and under a
// word of its own, and a list without one does not show the word.
func TestNotApplicable(t *testing.T) {
	smb := server("files.example", "", netreport.Service{SMB: &smbreport.Report{ServerDetected: true, Versions: []settingreport.Algorithm{{Name: smbreport.Version311, Primitives: []string{"AES-CMAC"}}}}})
	report := Build(list.All(), []results.Record{smb, server("old.example", "", netreport.Service{TLS: tlsReport("TLS 1.2", "", "")})}, nil, nil, nil, "r")
	item := report.Services[1]
	if item.KeyEstablishment() != judgement.NotApplicable || item.Overall() != judgement.NotApplicable || item.Answer != machinereport.ReadyNotApplicable || len(item.ShortReasons()) != 1 {
		t.Errorf("%+v", item)
	}
	if NoSoftware(report.Services) != 0 {
		t.Error("counted as a machine without software")
	}
	for name, c := range map[string]struct {
		words []string
		of    func(Item) string
	}{"key establishment": {KeyEstablishmentWords, KeyEstablishmentOf}, "overall": {OverallWords, OverallOf}} {
		if words := WordsFor(report.Services, c.words, c.of); words[len(words)-1] != judgement.NotApplicable {
			t.Errorf("%s: %q", name, words)
		}
		if words := WordsFor(report.Services[:1], c.words, c.of); slices.Contains(words, judgement.NotApplicable) {
			t.Errorf("%s, without one: %q", name, words)
		}
	}
}
