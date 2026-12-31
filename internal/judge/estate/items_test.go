package estate

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/subject/list"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// TestRedirectedServer: a server that another redirected to has a line of its
// own, named after it, and so has the HTTP/3 service it advertises; the full
// report is the first server's, once.
func TestRedirectedServer(t *testing.T) {
	ready, old := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768"), tlsReport("TLS 1.2", "", "")
	target := netreport.Target{Host: "2001:db8::2", Port: 443, IPAddress: "2001:db8::2"}
	record := server("front.example", "192.0.2.6", netreport.Service{Protocol: netreport.ProtocolTLS, TLS: ready,
		RedirectScan: &netreport.Service{Protocol: netreport.ProtocolTLS, TLS: ready, Target: target,
			QUICScan: &netreport.Service{Protocol: netreport.ProtocolQUIC, TLS: old, Target: target}}})
	report := Build(list.All(), []results.Record{record}, nil, nil, nil, "r")
	names := []string{}
	for _, item := range report.Services {
		names = append(names, item.Name)
	}
	slices.Sort(names)
	want := []string{"[2001:db8::2]:443 (redirected from front.example:443)", "[2001:db8::2]:443 over QUIC", "front.example:443"}
	if !slices.Equal(names, want) {
		t.Errorf("got %q, want %q", names, want)
	}
	if full := report.Reports(); len(full) != 1 || full[0].Name != "front.example:443" {
		t.Errorf("full reports: %+v", full)
	}
}

// TestReportIsNamedAfterTheServerScanned: whichever of its two lines is worse,
// and so comes first.
func TestReportIsNamedAfterTheServerScanned(t *testing.T) {
	ready, old := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768"), tlsReport("TLS 1.2", "", "")
	for name, pair := range map[string][2]*netreport.Service{
		"the first is worse":  {{TLS: old}, {TLS: ready}},
		"the second is worse": {{TLS: ready}, {TLS: old}},
	} {
		pair[1].Target = netreport.Target{Host: "back.example", Port: 443}
		pair[0].RedirectScan = pair[1]
		full := Build(list.All(), []results.Record{server("front.example", "192.0.2.6", *pair[0])}, nil, nil, nil, "r").Reports()
		if len(full) != 1 || full[0].Name != "front.example:443" {
			t.Errorf("%s: %+v", name, full)
		}
	}
}

// TestReasonWithoutAPath: a part that is no file has no empty brackets.
func TestReasonWithoutAPath(t *testing.T) {
	record := results.Record{Kind: results.KindMachine, Machine: &machinereport.Report{PQReadiness: &machinereport.PQReadiness{
		Answers: machinereport.NewAnswers(machinereport.AnswerTLS, No), Parts: []machinereport.PQPart{{Protocol: machinereport.AnswerTLS, What: "Windows SChannel", PostQuantum: No, Why: "too old"}}}}}
	if got := Build(list.All(), nil, nil, []results.Record{record}, nil, "r").Machines[0].Reasons; !reflect.DeepEqual(got, plainLines("Windows SChannel (TLS): too old")) {
		t.Errorf("got %q", got)
	}
}

// TestOnlyQUICIsTheHTTP3Service: the web server on the same port as the HTTP/3
// service it advertised before is not taken for that service.
func TestOnlyQUICIsTheHTTP3Service(t *testing.T) {
	ready := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768")
	quic := server("web.example", "192.0.2.7", netreport.Service{Protocol: netreport.ProtocolQUIC, TLS: ready}).Service
	day := func(n int) time.Time { return time.Date(2026, 12, n, 0, 0, 0, 0, time.UTC) }
	web := func(at time.Time) results.Record {
		record := server("web.example", "192.0.2.7", netreport.Service{Protocol: netreport.ProtocolTLS, TLS: ready, QUICScan: quic})
		record.SavedAt = at
		return record
	}
	alone := results.Record{Kind: results.KindService, SavedAt: day(2), Service: quic}

	for name, c := range map[string]struct {
		records []results.Record
		quicAt  time.Time
	}{
		"alone is newest":            {[]results.Record{web(day(1)), alone}, day(2)},
		"alone is newest, first":     {[]results.Record{alone, web(day(1))}, day(2)},
		"advertised is newest":       {[]results.Record{web(day(3)), alone}, day(3)},
		"two that advertise, newest": {[]results.Record{web(day(3)), alone, web(day(1))}, day(3)},
	} {
		at := []time.Time{}
		for _, item := range Build(list.All(), c.records, nil, nil, nil, "r").Services {
			if strings.Contains(item.Name, "QUIC") {
				at = append(at, item.Checked)
			}
		}
		if len(at) != 1 || !at[0].Equal(c.quicAt) {
			t.Errorf("%s: %v, want one from %v", name, at, c.quicAt)
		}
	}
}

// TestLinks: a server or client is linked to the machine it is on, and says why
// if that cannot be told. One at this machine's own address, by name or by
// number, is on the machine that scanned it.
func TestLinks(t *testing.T) {
	ready := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768")
	host := results.Record{Kind: results.KindMachine, MachineID: "scanner", Machine: &machinereport.Report{Machine: machinereport.Machine{HostName: "box", Addresses: []string{"192.0.2.3"}},
		PQReadiness: &machinereport.PQReadiness{Answers: machinereport.NewAnswers(machinereport.AnswerTLS, machinereport.ReadyNo)}}}
	twin := func(id string) results.Record {
		return results.Record{Kind: results.KindMachine, MachineID: id, Machine: &machinereport.Report{Machine: machinereport.Machine{HostName: id, Addresses: []string{"198.51.100.1"}}, PQReadiness: &machinereport.PQReadiness{}}}
	}
	records := []results.Record{
		server("me.example", "127.0.0.1", netreport.Service{TLS: ready}),
		server("localhost", "", netreport.Service{TLS: ready}),
		server("far.example", "198.51.100.1", netreport.Service{TLS: ready}),
	}
	report := Build(list.All(), records, nil, []results.Record{host, twin("a"), twin("b")}, nil, "r")
	for _, item := range report.Services {
		near := !strings.HasPrefix(item.Name, "far")
		if near && (item.RunsOn == "" || item.RunsOnAnswer != No || item.RunsOnKeyEstablishment != judgement.NoPQ || item.NotLinked != "") {
			t.Errorf("%s: %+v", item.Name, item)
		}
		if number := report.MachineNumber(item); near != (number > 0) || near && report.Machines[number-1].Name != item.RunsOn {
			t.Errorf("%s: machine number %d, on %q", item.Name, number, item.RunsOn)
		}
		if !near && (item.RunsOn != "" || item.NotLinked == "") {
			t.Errorf("%s: on %q, not linked because %q", item.Name, item.RunsOn, item.NotLinked)
		}
	}
	for _, machine := range report.Machines {
		if want := map[string]int{"box": 2}[machine.Name]; len(machine.Serves) != want {
			t.Errorf("%s serves %q, want %d", machine.Name, machine.Serves, want)
		}
		if !slices.IsSortedFunc(machine.Serves, wording.CompareNames) {
			t.Errorf("%s serves %q, not in order", machine.Name, machine.Serves)
		}
	}
}

// TestProof: "Not used" is said of something with an overall answer and no
// certificate line, and not of a container image, which has neither.
func TestProof(t *testing.T) {
	item := Item{}
	if got := item.Proof(); got != "" {
		t.Errorf("an image: %q", got)
	}
	item.Summary.Status.State = judgement.Ready
	if got := item.Proof(); got != "Not used" {
		t.Errorf("no certificate line: %q", got)
	}
	item.Summary.Authentication.State = "Classical"
	if got := item.Proof(); got != "Classical" {
		t.Errorf("a certificate line: %q", got)
	}
}

func TestNoSoftware(t *testing.T) {
	if got := NoSoftware([]Item{{Answer: None}, {Answer: No}, {Answer: None}, {}}); got != 2 {
		t.Errorf("got %d, want 2", got)
	}
}

// TestImageReasons: an image that is not ready is explained by what is not, and
// a ready one by what makes it so.
func TestImageReasons(t *testing.T) {
	part := func(name, answer string) machinereport.PQPart {
		return machinereport.PQPart{Protocol: machinereport.AnswerTLS, What: name, PostQuantum: answer, Why: "tried", Path: "/lib/" + name}
	}
	image := func(name, answer string, parts ...machinereport.PQPart) machinereport.ImageReadiness {
		return machinereport.ImageReadiness{Name: name, Answers: machinereport.NewAnswers(machinereport.AnswerTLS, answer), Parts: parts}
	}
	good, bad := part("new.so", Yes), part("old.so", No)
	record := results.Record{Kind: results.KindMachine, Machine: &machinereport.Report{Machine: machinereport.Machine{HostName: "box"},
		PQReadiness: &machinereport.PQReadiness{Images: []machinereport.ImageReadiness{image("mixed", Partly, good, bad), image("ready", Yes, good)}}}}
	for _, item := range Build(list.All(), nil, nil, []results.Record{record}, nil, "r").Images {
		want := map[string]string{"mixed": "old.so", "ready": "new.so"}[item.Name]
		if len(item.Reasons) != 1 || !strings.Contains(item.Reasons[0].String(), want) {
			t.Errorf("%s: %q, want only %s", item.Name, item.Reasons, want)
		}
	}
}

// TestCertificateLine: who uses a certificate is said only if that is known.
func TestCertificateLine(t *testing.T) {
	part := machinereport.PQPart{What: "web.example", PostQuantum: No, Why: "RSA"}
	if got := certificateLine(nil, part).String(); got != "web.example: not post-quantum (RSA)" {
		t.Errorf("nobody: %q", got)
	}
	part.Programs = []string{"nginx"}
	if got := certificateLine(nil, part).String(); got != "web.example (named by nginx): not post-quantum (RSA)" {
		t.Errorf("not known to run: %q", got)
	}
	running := &machinereport.RunningPrograms{Complete: true}
	for use, want := range map[string]string{machinereport.UseSetToStart: "not running, but set to start", machinereport.UseSwitchedOff: "not running, and not set to start"} {
		part.Use = use
		if got := certificateLine(running, part).String(); got != "web.example ("+want+"): not post-quantum (RSA)" {
			t.Errorf("%s: %q", use, got)
		}
	}
	if got := (&machinereport.RunningPrograms{}).IdleServer(machinereport.UseSetToStart); got != "not seen running, but set to start" {
		t.Errorf("not every program was seen: %q", got)
	}
}

// TestClientService: a client is called by the name its protocol gives it.
func TestClientService(t *testing.T) {
	item := clientItem(list.All(), &netreport.Client{Protocol: "odd"})
	if item.ProtocolName != "ODD" || item.Answer != Unknown || item.Reasons[0].Text != "Hordwise could not read what the client offered" {
		t.Errorf("nothing read: %+v", item)
	}
	item = clientItem(list.All(), &netreport.Client{Protocol: "ssh", SSH: &sshreport.ClientReport{ClientBanner: "SSH-2.0-PuTTY"}})
	if item.ProtocolName != "SSH PuTTY" {
		t.Errorf("an SSH client: %+v", item)
	}
}

// TestReasonLine: what uses a part goes with its name, and where it is and
// what can be done about it are kept apart.
func TestReasonLine(t *testing.T) {
	part := machinereport.PartGroup{PQPart: machinereport.PQPart{Protocol: machinereport.AnswerTLS, What: "a", Why: "too old" + wording.Advice + "upgrade", Path: "/lib/a", In: "a container"}, Others: []string{"/lib/b"}}
	want := Line{Text: "a (TLS, used by nginx): too old", Paths: []string{"/lib/a (and 1 more copy) in a container"}, Advice: "upgrade"}
	if got := reasonLine(part, "used by nginx"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got := reasonLine(machinereport.PartGroup{PQPart: machinereport.PQPart{Protocol: machinereport.AnswerTLS, What: "a", Why: "too old"}}, ""); !reflect.DeepEqual(got, Line{Text: "a (TLS): too old"}) {
		t.Errorf("nothing more is known: %+v", got)
	}
	for want, part := range map[string]machinereport.PQPart{
		"tunnel wg0 (VPN, wg-quick, running): bad":            {Protocol: machinereport.AnswerVPN, What: "tunnel wg0 (wg-quick)"},
		"Go program x (TLS, built with go1.26, running): bad": {Protocol: machinereport.AnswerTLS, What: "Go program x (go1.26)", Label: "Go program x", Detail: "built with go1.26"},
		"NSS 3 (TLS, bundled copy, running): bad":             {Protocol: machinereport.AnswerTLS, What: "NSS 3", Bundled: true},
	} {
		part.Why = "bad"
		if got := reasonLine(machinereport.PartGroup{PQPart: part}, "running"); got.Text != want {
			t.Errorf("got %q, want %q", got.Text, want)
		}
	}
}

// TestCertificateUse: services that share a certificate are not all said to
// run because one does.
func TestCertificateUse(t *testing.T) {
	all, some := &machinereport.RunningPrograms{Complete: true}, &machinereport.RunningPrograms{}
	shared := []string{"Apache", "Postfix", "nginx"}
	for _, test := range []struct {
		running        *machinereport.RunningPrograms
		use            string
		programs, idle []string
		want           string
	}{
		{all, machinereport.UseListening, shared, []string{"Postfix"}, "used by Apache and nginx, which are running; named by Postfix, which is not running"},
		{some, machinereport.UseRunning, shared, []string{"Apache", "Postfix"}, "used by nginx, which is running; named by Apache and Postfix, which were not seen running"},
		{some, machinereport.UseNotSeen, []string{"nginx"}, []string{"nginx"}, "named by nginx, which was not seen running"},
		{nil, "", shared, nil, "named by Apache, Postfix and nginx"},
	} {
		if got := certificateUse(test.running, machinereport.PQPart{Use: test.use, Programs: test.programs, NotRunning: test.idle}); got != test.want {
			t.Errorf("got %q, want %q", got, test.want)
		}
	}
}

// TestSettingNamedByAService: a setting that a service's reason names is not
// listed again, and one that no service names is.
func TestSettingNamedByAService(t *testing.T) {
	setting := func(item string, line int) machinereport.PQPart {
		return machinereport.PQPart{Protocol: machinereport.AnswerTLS, Kind: machinereport.KindSetting, What: "nginx setting `x`", Label: "nginx setting", Item: item, Path: "/f", Line: line, PostQuantum: No, Why: "`x` is bad"}
	}
	service := machinereport.PQPart{Protocol: machinereport.AnswerTLS, Kind: machinereport.KindService, What: "nginx on port 443",
		Use: machinereport.UseListening, Programs: []string{"nginx"}, Ports: []int{443}, PostQuantum: No, Why: "bad", Causes: []machinereport.Cause{{Item: "one", Where: "/f line 1"}}}
	record := results.Record{Kind: results.KindMachine, Machine: &machinereport.Report{PQReadiness: &machinereport.PQReadiness{
		Answers: machinereport.NewAnswers(machinereport.AnswerTLS, No), Parts: []machinereport.PQPart{setting("one", 1), setting("two", 2), service}}}}
	want := []Line{{Text: "nginx on port 443 (TLS, running): bad", Paths: []string{"/f line 1"}}, {Text: "nginx setting (TLS): `x` is bad", Paths: []string{"/f line 2"}}}
	if got := Build(list.All(), nil, nil, []results.Record{record}, nil, "r").Machines[0].Reasons; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
}

// TestPartUse: a program is running, and a library is used by one.
func TestPartUse(t *testing.T) {
	complete := &machinereport.RunningPrograms{Complete: true}
	for want, part := range map[string]machinereport.PQPart{
		"":                           {},
		"used by a, listening on 25": {Use: machinereport.UseListening, Programs: []string{"a"}, Ports: []int{25}},
		"running, listening on 22":   {Use: machinereport.UseListening, Kind: machinereport.KindProgram, Programs: []string{"sshd"}, Ports: []int{22}},
		"no running program uses it, but a, b link to it": {Use: machinereport.UseLinked, Programs: []string{"a", "b"}},
		"not running, but set to start":                   {Use: machinereport.UseSetToStart},
	} {
		if got := partUse(complete, part); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// TestJoinSame: what is said about several places is said once, with their paths below it.
func TestJoinSame(t *testing.T) {
	unread := func(path string) Line { return Line{Text: "VPN settings (VPN): not readable", Paths: []string{path}} }
	nowhere := Line{Text: "unknown program (TLS): bad"}
	other := Line{Text: "VPN settings (VPN): not readable", Paths: []string{"/d"}, Advice: "remove it"}
	got := joinSame([]Line{unread("/a"), nowhere, unread("/b"), nowhere, other})
	want := []Line{{Text: "VPN settings (VPN): not readable", Paths: []string{"/a", "/b"}}, nowhere, nowhere, other}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := want[0].String(); got != "VPN settings (VPN): not readable (/a, /b)" {
		t.Errorf("on one line: %q", got)
	}
}

// TestShortReasons: with no post-quantum key establishment, the reasons say more than the
// summary does. Otherwise the summary's reason is enough.
func TestShortReasons(t *testing.T) {
	for _, test := range []struct{ state, summary, want string }{
		{judgement.NoPQ, "none", "a|b"}, {judgement.PQWithFallback, "ML-KEM-768", "ML-KEM-768"}, {judgement.PQWithFallback, "", "a|b"},
	} {
		item := Item{Summary: judgement.Summary{KeyEstablishment: judgement.Line{State: test.state, Reason: test.summary}}, Reasons: plainLines("a", "b")}
		if got := strings.Join(item.ShortReasons(), "|"); got != test.want {
			t.Errorf("%+v: got %q", test, got)
		}
	}
}

// TestAuthenticationReason: it is given only where the authentication is what holds the
// answer back.
func TestAuthenticationReason(t *testing.T) {
	for _, test := range []struct{ keys, overall, want string }{
		{judgement.PQWithFallback, judgement.Ready, ""},
		{judgement.NoPQ, judgement.KeyEstablishmentNotReady, ""},
		{judgement.Unknown, judgement.Unknown, ""},
		{judgement.PQWithFallback, judgement.Unknown, "The certificate was not checked, and the policy requires post-quantum ones."},
		{judgement.PQWithFallback, judgement.CertificateNotReady, "The policy does not accept classical certificates and SSH keys."},
	} {
		item := Item{Summary: judgement.Summary{KeyEstablishment: judgement.Line{State: test.keys}, Status: judgement.Line{State: test.overall}}}
		if got := item.AuthenticationReason(); got != test.want {
			t.Errorf("%+v: got %q", test, got)
		}
	}
}
