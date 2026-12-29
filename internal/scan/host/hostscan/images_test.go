package hostscan

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/dernspur/dernspur/internal/data/containerpaths"
	"github.com/dernspur/dernspur/internal/data/report/cryptopolicyreport"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/opensslreport"
	"github.com/dernspur/dernspur/internal/data/report/softwarereport"
	"github.com/dernspur/dernspur/internal/judge/readiness"
	"github.com/dernspur/dernspur/internal/scan/host/containers"
)

// A later layer's file replaces the one below it.
func TestImageAnswers(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "l/top/usr/lib/libcrypto.so.3"), "new")
	names := &containers.Names{Images: []containers.Image{
		{Name: "old", Layers: []string{"/l/base"}},
		{Name: "updated", Layers: []string{"/l/base", "/l/top"}},
		{Name: "empty", Layers: []string{"/l/other"}},
	}}
	report := &machinereport.Report{Libraries: []softwarereport.Library{
		{Path: "/l/base/usr/lib/libcrypto.so.3"}, {Path: "/l/top/usr/lib/libcrypto.so.3"},
	}}
	recordImages(report, names, root)
	got := readiness.ImageAnswers([]machinereport.PQPart{
		{Protocol: machinereport.AnswerTLS, PostQuantum: machinereport.ReadyNo, Path: "/l/base/usr/lib/libcrypto.so.3"},
		{Protocol: machinereport.AnswerTLS, PostQuantum: machinereport.ReadyYes, Path: "/l/top/usr/lib/libcrypto.so.3"},
	}, report.ReadinessFacts.Images)
	answers := map[string]string{}
	for _, image := range got {
		answers[image.Name] = image.Answers.Of(machinereport.AnswerTLS)
	}
	if answers["old"] != machinereport.ReadyNo || answers["updated"] != machinereport.ReadyYes || answers["empty"] != machinereport.ReadyNone {
		t.Errorf("%v", answers)
	}
}

// An openssl.cnf that an image has and does not read is hidden there, and does not count in
// its answer. It still counts in that of the image it comes from.
func TestImageAnswersUnusedSettings(t *testing.T) {
	const file = "/l/base/etc/ssl/openssl.cnf"
	base, child := []string{"/l/base"}, []string{"/l/base", "/l/top"}
	names := &containers.Names{Images: []containers.Image{{Name: "old", Layers: base}, {Name: "relinked", Layers: child}}}
	report := &machinereport.Report{ContainerOpenSSLConfigs: []opensslreport.ContainerConfig{
		{Path: file, DefaultSettings: []string{"Groups = P-256"}, UnusedIn: []containerpaths.Image{{Layers: child}}}}}
	recordImages(report, names, t.TempDir())
	got := readiness.ImageAnswers([]machinereport.PQPart{
		{Protocol: machinereport.AnswerTLS, PostQuantum: machinereport.ReadyYes, Path: "/l/base/usr/lib/libssl.so.3"},
		{Protocol: machinereport.AnswerTLS, PostQuantum: machinereport.ReadyNo, Path: file},
	}, report.ReadinessFacts.Images)
	if len(got) != 2 || len(got[0].Parts) != 2 || len(got[1].Parts) != 1 || got[1].Answers.Of(machinereport.AnswerTLS) != machinereport.ReadyYes {
		t.Errorf("%+v", got)
	}
}

// An image whose OpenSSL reads another file than the one that brings the crypto policy in
// is told apart from the image with the same layers, in a saved report too.
func TestPolicyNotFollowedIsSaved(t *testing.T) {
	const layer = "/var/lib/docker/overlay2/abc/diff"
	const config = layer + "/etc/pki/tls/openssl.cnf"
	names := &containers.Names{Images: []containers.Image{{Name: "follows", Layers: []string{layer}}, {Name: "does not", Layers: []string{layer}}}}
	report := &machinereport.Report{ContainerCryptoPolicies: []cryptopolicyreport.InContainers{{Path: layer + cryptopolicyreport.StateFile,
		OpenSSLConfigs: []string{config}, NotFollowedIn: []containerpaths.Image{{Name: "does not", Layers: []string{layer}}}, Policy: &cryptopolicyreport.Policy{Name: "DEFAULT"}}}}
	recordImages(report, names, t.TempDir())
	text, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var saved machinereport.Report
	if err := json.Unmarshal(text, &saved); err != nil {
		t.Fatal(err)
	}
	for _, image := range saved.ReadinessFacts.Images {
		if hidden := slices.Contains(image.Hidden, config); hidden != (image.Name == "does not") {
			t.Errorf("%s: hidden %v", image.Name, hidden)
		}
	}
}
