package services

import (
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/vncreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// vncServer is a VNC server that offers the types.
func vncServer(port int, types ...vncreport.TypeReport) servicereport.Service {
	return servicereport.Service{Port: port, Programs: []string{"Xvnc"}, ProtocolName: "VNC remote desktop", VNC: &vncreport.Report{SecurityTypes: types}}
}

// TestVNCReadiness: only a VNC server that offers TLS counts towards the machine's answer about TLS, and
// its other ways to log in count against it.
func TestVNCReadiness(t *testing.T) {
	password, x509 := vncreport.DescribeType(vncreport.TypePassword), vncreport.DescribeSubtype(261)
	withTLS := vncServer(5903, x509, password)
	withTLS.TLS = accepting("X25519MLKEM768", "ML-KEM-768", "X25519")
	report := &machinereport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
		vncServer(5901, password), vncServer(5902, x509), withTLS, vncServer(5904, vncreport.DescribeSubtype(258))}}}
	got := []string{}
	for _, part := range (Subject{}).Conclude(report, nil) {
		got = append(got, part.What+": "+part.PostQuantum)
		if strings.Contains(part.Why, "cause") {
			t.Errorf("%s: a cause is given: %s", part.What, part.Why)
		}
	}
	want := []string{"Xvnc on port 5902: " + machinereport.ReadyUnknown, "Xvnc on port 5903: " + machinereport.ReadyPartly, "Xvnc on port 5904: " + machinereport.ReadyNo}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// keeping takes down the verdicts as well as the problems.
type keeping struct {
	noted
	verdicts []string
}

func (k *keeping) Judge(part, item string, v judgement.Verdict) {
	k.verdicts = append(k.verdicts, part+" "+item+" "+v.Classification)
}

// strict is a policy that accepts nothing with cryptography.
type strict struct{ subject.Classifier }

func (strict) ClassifyAs(protocol, _, _ string, primitives []string) judgement.Verdict {
	if protocol != "vnc" {
		panic("judged as " + protocol)
	}
	if len(primitives) == 0 {
		return judgement.Verdict{Classification: judgement.NotCovered}
	}
	return judgement.Verdict{Classification: judgement.NonCompliant, Reasons: []judgement.Reason{{Primitives: primitives, Text: "bad"}}}
}

// TestVNCFindings: each type is judged under its service's name, and one without cryptography is not judged.
func TestVNCFindings(t *testing.T) {
	report := &machinereport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
		vncServer(5901, vncreport.DescribeType(vncreport.TypePassword), vncreport.DescribeType(vncreport.TypeNone)),
		{Port: 5902, NotChecked: "no answer"}}}}
	host := &keeping{}
	Subject{}.Judge(report, strict{}, host)
	if want := []string{"service Xvnc on port 5901: way to log in VNC password (DES: bad)"}; !slices.Equal(host.lines, want) {
		t.Errorf("findings %q", host.lines)
	}
	if want := []string{vncreport.PartSecurityType + " Xvnc on port 5901: VNC password " + judgement.NonCompliant}; !slices.Equal(host.verdicts, want) {
		t.Errorf("verdicts %q", host.verdicts)
	}
}

func TestSeveralWaysToLogIn(t *testing.T) {
	g := &reasonGroup{}
	g.add(loginKind, "A")
	g.add(loginKind, "B")
	if got := g.String(); got != "2 ways to log in, such as A" {
		t.Error(got)
	}
}

// TestDrawVNC: a server without TLS has its row, and the notes say which ports they are about.
func TestDrawVNC(t *testing.T) {
	draw := func(services ...servicereport.Service) string {
		p := &page{}
		Subject{}.Draw(&machinereport.Report{ServiceCheck: &servicereport.Check{Services: services}}, &judgement.Report{}, nil, p)
		return strings.Join(p.lines, "\n")
	}
	one, two := vncServer(5901, vncreport.DescribeType(vncreport.TypePassword)), vncServer(5902, vncreport.DescribeType(vncreport.TypeRSAAES))
	one.VNC.Notes, two.VNC.Notes, two.VNC.Problems = []string{"The same."}, []string{"The same."}, []string{"no key"}
	got := draw(one, two)
	for _, want := range []string{"VNC remote desktop | none |  | answer " + machinereport.ReadyNo, "KEY SIZE", "5902 | RSA-AES | not known", "Ports 5901 and 5902: The same.", "Port 5902: no key."} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in %q", want, got)
		}
	}
	if got := draw(one); strings.Contains(got, "KEY SIZE") {
		t.Errorf("no type has a key: %q", got)
	}
	if got := draw(servicereport.Service{Port: 1, NotChecked: "x"}); strings.Contains(got, "log in") {
		t.Errorf("no VNC server: %q", got)
	}
}
