package readiness

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// TestImageAnswers: an image is judged on what is in its own layers, as a
// container made from it would see it.
func TestImageAnswers(t *testing.T) {
	yes, no, none := machinereport.ReadyYes, machinereport.ReadyNo, machinereport.ReadyNone
	parts := []machinereport.PQPart{
		{Protocol: machinereport.AnswerTLS, What: "OpenSSL 3.5", Path: "/store/a/usr/lib/libssl.so", In: "image a", Bundled: true, PostQuantum: yes},
		{Protocol: machinereport.AnswerTLS, What: "OpenSSL 1.1", Path: "/store/base/usr/lib/libssl.so", PostQuantum: no},
		{Protocol: machinereport.AnswerTLS, What: "OpenSSL 1.0", Path: "/usr/lib/libssl.so", PostQuantum: no},          // the machine's own
		{Protocol: machinereport.AnswerTLS, What: "OpenSSL 0.9", Path: "/store/a2/usr/lib/libssl.so", PostQuantum: no}, // a folder whose name starts the same
	}
	got := ImageAnswers(parts, []machinereport.ContainerImage{
		{Name: "zeta", Layers: []string{"/store/a", "/store/base"}, Hidden: []string{"/store/base/usr/lib/libssl.so"}},
		{Name: "both", Layers: []string{"/store/a", "/store/base"}},
		{Name: "empty image", Layers: []string{"/store/empty"}},
		{Name: "empty container", Layers: []string{"/store/empty"}, Container: true},
		{Name: "a container", Layers: []string{"/store/base"}, Container: true},
	})
	want := []struct{ name, tls string }{{"a container", no}, {"both", machinereport.ReadyPartly}, {"empty image", none}, {"zeta", yes}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, w := range want {
		if got[i].Name != w.name || got[i].Answers.Of(machinereport.AnswerTLS) != w.tls {
			t.Errorf("%d: %s is %s, want %s %s", i, got[i].Name, got[i].Answers.Of(machinereport.AnswerTLS), w.name, w.tls)
		}
	}
	if part := got[3].Parts[0]; part.Path != "/usr/lib/libssl.so" || part.In != "" || part.Bundled {
		t.Errorf("as the container sees it: %+v", part)
	}
}

// One library has the answer of each image it is in, and the usual one in an image
// that has none of its own.
func TestImageAnswersThatDiffer(t *testing.T) {
	yes, no := machinereport.ReadyYes, machinereport.ReadyNo
	base, top, other := []string{"/store/base"}, []string{"/store/base", "/store/top"}, []string{"/store/base", "/store/other"}
	inImages := []machinereport.AnswerInImage{{Layers: base, PostQuantum: no, Why: "forbidden"}, {Layers: top, PostQuantum: yes, Why: "allowed"}}
	images := []machinereport.ContainerImage{{Name: "base", Layers: base}, {Name: "other", Layers: other}, {Name: "top", Layers: top}}
	for library, want := range map[string][3]string{
		yes: {no + " forbidden", yes + " usual", yes + " allowed"},
		no:  {no + " forbidden", no + " usual", yes + " allowed"},
	} {
		got := ImageAnswers([]machinereport.PQPart{{Protocol: machinereport.AnswerTLS, Path: "/store/base/lib", PostQuantum: library, Why: "usual", InImages: inImages}}, images)
		for i, image := range got {
			if is := image.Answers.Of(machinereport.AnswerTLS) + " " + image.Parts[0].Why; is != want[i] {
				t.Errorf("a library that is %q, in %s: %q, want %q", library, image.Name, is, want[i])
			}
		}
	}
}

// TestUnusedCopies: an old copy that nothing runs does not spoil the answer,
// but only if every program was seen, and something else is in use.
func TestUnusedCopies(t *testing.T) {
	part := func(answer, use string) machinereport.PQPart {
		return machinereport.PQPart{Protocol: machinereport.AnswerTLS, PostQuantum: answer, Use: use}
	}
	yes, no, partly, unknown := machinereport.ReadyYes, machinereport.ReadyNo, machinereport.ReadyPartly, machinereport.ReadyUnknown
	unused := part(no, machinereport.UseNotSeen)
	for name, c := range map[string]struct {
		parts    []machinereport.PQPart
		complete bool
		want     string
	}{
		"listening":            {[]machinereport.PQPart{part(yes, machinereport.UseListening), unused}, true, yes},
		"running":              {[]machinereport.PQPart{part(yes, machinereport.UseRunning), unused}, true, yes},
		"linked":               {[]machinereport.PQPart{part(yes, machinereport.UseLinked), unused}, true, yes},
		"not every program":    {[]machinereport.PQPart{part(yes, machinereport.UseRunning), unused}, false, partly},
		"nothing in use":       {[]machinereport.PQPart{part(yes, machinereport.UseNotSeen), unused}, true, partly},
		"not known if used":    {[]machinereport.PQPart{part(yes, machinereport.UseRunning), part(no, "")}, true, partly},
		"another protocol's":   {[]machinereport.PQPart{{Protocol: machinereport.AnswerSSH, Use: machinereport.UseRunning}, unused}, true, no},
		"ready and not known":  {[]machinereport.PQPart{part(yes, ""), part(unknown, "")}, true, partly},
		"not ready, not known": {[]machinereport.PQPart{part(no, ""), part(unknown, "")}, true, no},
		"not known":            {[]machinereport.PQPart{part(unknown, "")}, true, unknown},
		"nothing":              {nil, true, machinereport.ReadyNone},
	} {
		if got := Overall(c.parts, machinereport.AnswerTLS, c.complete); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// TestReplacedLibraries: an old copy still running is judged by what was read
// from its programs' memory, or is unknown.
func TestReplacedLibraries(t *testing.T) {
	const path = "/usr/lib/libcrypto.so.3"
	for name, c := range map[string]struct {
		was                     machinereport.ReplacedLibrary
		answer, what, use, says string
	}{
		"not read":       {machinereport.ReplacedLibrary{Path: path, Programs: []string{"nginx"}}, machinereport.ReadyUnknown, "OpenSSL (old copy, still running)", machinereport.UseRunning, "could not be read"},
		"no version":     {machinereport.ReplacedLibrary{Path: path, Name: "OpenSSL"}, machinereport.ReadyUnknown, "OpenSSL (old copy, still running)", machinereport.UseRunning, "could not be read"},
		"old":            {machinereport.ReplacedLibrary{Path: path, Name: "OpenSSL", Version: "3.0.2"}, machinereport.ReadyNo, "OpenSSL 3.0.2 (old copy, still running)", machinereport.UseRunning, "has no ML-KEM"},
		"new, listening": {machinereport.ReplacedLibrary{Path: path, Name: "OpenSSL", Version: "3.5.0", Capabilities: []string{catalogue.MLKEM}, Programs: []string{"nginx"}, Ports: []int{443}}, machinereport.ReadyYes, "OpenSSL 3.5.0 (old copy, still running)", machinereport.UseListening, "supports ML-KEM"},
	} {
		got := replacedParts(list.All(), []machinereport.ReplacedLibrary{c.was, {Path: "/usr/lib/libother.so"}})
		if len(got) != 1 {
			t.Errorf("%s: %+v", name, got)
			continue
		}
		part := got[0]
		if part.PostQuantum != c.answer || part.What != c.what || part.Use != c.use || !strings.Contains(part.Why, c.says) || part.Version != c.was.Version ||
			len(part.Programs) != len(c.was.Programs) {
			t.Errorf("%s: %+v", name, part)
		}
	}
}
