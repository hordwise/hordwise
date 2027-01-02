package main

// What the scan reads and what the reports judge are separate: the collectors know nothing of
// the subjects, nor the subjects of the collectors (dependencies_test.go), and a name is all
// that ties one to the other. Only the whole program has both, and these tests hold the two
// lists to each other.

import (
	"slices"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensshreport"
	"github.com/hordwise/hordwise/internal/data/report/vpnreport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/collectors"
	"github.com/hordwise/hordwise/internal/scan/listener"
	"github.com/hordwise/hordwise/internal/scan/protocols/starttls"
	"github.com/hordwise/hordwise/internal/scan/scanner"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// nothingToRead are the subjects with no collector, as other parts of the scan put their
// facts in the report: the packages, the libraries, the version of macOS.
var nothingToRead = []string{"packages", "tls_stacks", "ssh_stacks", "macos_tls"}

// TestEverySubjectIsRead: a subject whose collector was left out of the list would find
// nothing, without an error, and what a collector without a subject finds would not be shown.
func TestEverySubjectIsRead(t *testing.T) {
	finders, hosts := []string{}, []string{}
	for _, finder := range list.All().Finders {
		finders = append(finders, finder.Name())
	}
	for _, host := range list.All().Hosts {
		if !slices.Contains(nothingToRead, host.Name()) {
			hosts = append(hosts, host.Name())
		}
	}
	names := func(readers []collecting.Reader) []string {
		found := []string{}
		for _, reader := range readers {
			found = append(found, reader.Name)
		}
		return found
	}
	// The same order too: things are found, and their problems listed, in the order of the
	// reports.
	if got := names(collectors.All().Finders); !slices.Equal(got, finders) {
		t.Errorf("the finders read are %q, and those judged are %q", got, finders)
	}
	if got := names(collectors.All().Parts); !slices.Equal(got, hosts) {
		t.Errorf("the parts read are %q, and those judged are %q", got, hosts)
	}
}

// TestEveryFileJudgedByItsUseIsWatched: the use of a file that a subject names
// (subject.StackPart) is only known if its collector has the scan look for it.
func TestEveryFileJudgedByItsUseIsWatched(t *testing.T) {
	report := &machinereport.Report{
		SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config", Program: "/usr/sbin/sshd"}},
		SChannel:   &windowsreport.SChannel{DLL: `C:\Windows\System32\schannel.dll`},
	}
	report.VPNSoftware = []vpnreport.Program{{Name: "strongSwan", Program: "/usr/sbin/charon"}}
	watched := []string{}
	for _, collector := range collecting.Offering[collecting.Watched](collectors.All().Parts) {
		watched = append(watched, collector.WatchedFiles(report)...)
	}
	seen := 0
	for _, host := range list.All().Hosts {
		stacked, ok := host.(subject.Stacked)
		if !ok {
			continue
		}
		for _, part := range stacked.Stacks(report) {
			if part.File == "" {
				continue
			}
			seen++
			if part.Folder || !slices.Contains(watched, part.File) {
				t.Errorf("%s asks who uses %s, which no collector has the scan look for", host.Name(), part.File)
			}
		}
	}
	if seen != 3 {
		t.Errorf("%d files are judged by their use, want 3: add the new one to the report of this test", seen)
	}
}

// throughTLS are the protocols whose results are a TLS report, which the TLS subject judges.
// In listening mode VNC is one too.
var throughTLS = []string{"openvpn", "quic", "dtls"}

// TestEveryProtocolIsJudged: what a scan or listening mode fills in needs a subject that
// judges and draws it, and a subject needs something that fills in its part.
func TestEveryProtocolIsJudged(t *testing.T) {
	// ownParts leaves out the names that are no protocol with a part of its own.
	ownParts := func(names []string, others ...string) []string {
		return slices.DeleteFunc(names, func(name string) bool {
			return name == scanner.ProtocolAuto || name == scanner.ProtocolTLS || starttls.IsSupported(name) || slices.Contains(others, name)
		})
	}

	judged := []string{}
	for _, own := range list.All().OwnProtocols() {
		judged = append(judged, own.Protocol())
	}
	// Remote Desktop is scanned as TLS, and that scan fills in a part of its own too.
	remoteDesktop := slices.Index(judged, starttls.RDP)
	if remoteDesktop < 0 {
		t.Fatal("no subject judges Remote Desktop's own encryption")
	}
	judged = slices.Delete(judged, remoteDesktop, remoteDesktop+1)
	if got := ownParts(scanner.AllProtocols(), throughTLS...); !slices.Equal(got, judged) {
		t.Errorf("the protocols scanned are %q, and those judged are %q", got, judged)
	}

	clients := []string{}
	for _, client := range list.All().Clients {
		clients = append(clients, client.Name())
	}
	if got := ownParts(listener.AllProtocols(), append(throughTLS, "vnc")...); !slices.Equal(got, ownParts(clients)) {
		t.Errorf("the clients read are %q, and those judged are %q", got, clients)
	}
}
