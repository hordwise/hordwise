package cbom

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/dotnetreport"
	"github.com/hordwise/hordwise/internal/data/report/goreport"
	"github.com/hordwise/hordwise/internal/data/report/javareport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensshreport"
	"github.com/hordwise/hordwise/internal/data/report/signingreport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/data/report/trustreport"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// placesOf gives a component's places, each as "path" or "path [context]".
func placesOf(c Component) []string {
	places := []string{}
	if c.Evidence == nil {
		return places
	}
	for _, o := range c.Evidence.Occurrences {
		place := o.Location
		if o.AdditionalContext != "" {
			place += " [" + o.AdditionalContext + "]"
		}
		places = append(places, place)
	}
	return places
}

// TestLocations: everything found in a file says where, in CycloneDX's own
// field, and what is not in a file has no evidence at all.
func TestLocations(t *testing.T) {
	both, stored, own, plain := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64)
	key := certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}
	report := &machinereport.Report{
		Machine: machinereport.Machine{HostName: "web01", OS: "linux"},
		Libraries: []softwarereport.Library{{Name: "OpenSSL", UpstreamVersion: "3.5.1", Path: "/usr/lib/libssl.so.3",
			OtherPaths: []string{"/opt/lib/libssl.so.3"}}},
		GoPrograms:     []goreport.Program{{Path: "/usr/bin/caddy", GoVersion: "go1.26", OtherPaths: []string{"/srv/caddy"}}},
		DotNetPrograms: []dotnetreport.Program{{Path: `C:\app\app.exe`, Target: "4.8"}},
		Java:           []javareport.Installation{{Path: "/usr/lib/jvm/java-21", Version: "21"}},
		JavaLibraries:  []javareport.Library{{Name: "Bouncy Castle", Version: "1.80", Archive: "/srv/app.war", Inside: "WEB-INF/lib/bcprov.jar"}},
		ContainerSSH:   []opensshreport.InContainers{{Path: "/usr/sbin/sshd", Version: "9.9", Server: true, Container: "Docker container shop"}},
		SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config", HostKeys: []opensshreport.HostKey{
			{Path: "/etc/ssh/ssh_host_ed25519_key", Type: "ssh-ed25519", Kind: "Ed25519", SHA256Fingerprint: "SHA256:host"},
			{Path: "/etc/ssh/ssh_host_rsa_key"}, // could not be read
		}}},
		// One certificate in two files, one of them a service's own in a container.
		Certificates: []certreport.MachineCertificate{{Store: "/etc/tls/web.pem", Container: "Docker container shop",
			Subject: "CN=web", SHA256Fingerprint: both, PublicKey: key}},
		CertificateFiles: []certreport.CertificateFile{
			{Path: "/home/alice/web.pem", Subject: "CN=web", SHA256Fingerprint: both, PublicKey: &key},
			{Path: "/home/alice/web.pem", Subject: "CN=web", SHA256Fingerprint: both, PublicKey: &key}, // twice in one bundle
		},
		StoreCertificates: []certreport.CertificateFile{{Path: `HKLM\CA`, Store: "Intermediate", Subject: "CN=CA", SHA256Fingerprint: stored, PublicKey: &key}},
		KeyFiles:          []certreport.KeyFile{{Path: "/srv/key.pem", Algorithm: "Ed25519"}},
		SigningKeys: []signingreport.Key{{Manager: "rpm", Name: "Vendor", Fingerprint: "AB12", Algorithm: "RSA", Bits: 4096,
			TrustedBy: []signingreport.KeySource{{File: "rpm database"}, {File: "/etc/pki/rpm-gpg/KEY"}}}},
		TrustStores: []trustreport.Store{{Path: "/etc/ssl/ca.pem", Roots: []trustreport.Root{
			{Subject: "CN=Own", SHA256Fingerprint: own, PublicKey: key, Source: trustreport.SourceAddedLocally},
			{Subject: "CN=Public", SHA256Fingerprint: plain, PublicKey: key, Source: trustreport.SourceDistribution},
		}}},
	}
	bom := BuildHost(list.All(), report)
	byRef := map[string]Component{}
	for _, c := range bom.Components {
		byRef[c.BOMRef] = c
	}
	for ref, want := range map[string][]string{
		"library:/usr/lib/libssl.so.3@3.5.1":                         {"/usr/lib/libssl.so.3", "/opt/lib/libssl.so.3"},
		"go:/usr/bin/caddy@go1.26":                                   {"/usr/bin/caddy", "/srv/caddy"},
		`dotnet:C:\app\app.exe`:                                      {`C:\app\app.exe`},
		"java:/usr/lib/jvm/java-21@21":                               {"/usr/lib/jvm/java-21"},
		"key:SHA256:host":                                            {"/etc/ssh/ssh_host_ed25519_key.pub"},
		"private-key:/etc/ssh/ssh_host_ed25519_key":                  {"/etc/ssh/ssh_host_ed25519_key"},
		"certificate:" + both:                                        {"/etc/tls/web.pem [Docker container shop]", "/home/alice/web.pem"},
		"certificate:" + stored:                                      {`HKLM\CA [Windows store Intermediate]`},
		"certificate:" + own:                                         {"/etc/ssl/ca.pem"},
		"certificate:" + plain:                                       {}, // as the public lists are (see truststore)
		"private-key:/srv/key.pem":                                   {"/srv/key.pem"},
		"signing-key:rpm:AB12":                                       {"/etc/pki/rpm-gpg/KEY"},
		"algorithm:Ed25519":                                          {},
		"jar:/srv/app.war!WEB-INF/lib/bcprov.jar#Bouncy Castle@1.80": {"/srv/app.war!WEB-INF/lib/bcprov.jar"},
		"openssh:Docker container shop/usr/sbin/sshd@9.9":            {"/usr/sbin/sshd [Docker container shop]"},
	} {
		c, found := byRef[ref]
		if !found {
			t.Errorf("no component %s in %v", ref, keys(byRef))
			continue
		}
		got := placesOf(c)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s is at %q, want %q", ref, got, want)
		}
	}
	// CycloneDX requires a location in each occurrence, and an empty list says nothing.
	text, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{`"location":""`, `"occurrences":null`, `"occurrences":[]`, `"evidence":{}`} {
		if strings.Contains(string(text), wrong) {
			t.Errorf("the CBOM has %s", wrong)
		}
	}
}

// TestLocationsNameTheirMachine: in a CBOM of several machines, a place says
// which machine it is on. A library on two of them is still one component, and
// an SSH host key a service sent is the same one as in the machine's file.
func TestLocationsNameTheirMachine(t *testing.T) {
	machine := func(name, path, other string) results.Record {
		return machineRecord(name, machinereport.Report{
			Libraries: []softwarereport.Library{{Name: "OpenSSL", UpstreamVersion: "3.5.1", Path: "/usr/lib/libssl.so.3", OtherPaths: []string{other}}},
			CertificateFiles: []certreport.CertificateFile{{Path: path, Subject: "CN=app", SHA256Fingerprint: strings.Repeat("6", 64),
				PublicKey: &certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}}},
			KeyFiles: []certreport.KeyFile{{Path: "/srv/key.pem", Algorithm: "Ed25519"}},
			SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config", HostKeys: []opensshreport.HostKey{
				{Path: "/etc/ssh/key", Type: "ssh-ed25519", Kind: "Ed25519", SHA256Fingerprint: "SHA256:" + name}}}},
		})
	}
	service := baseReport()
	service.SSH = &sshreport.Report{HostKeys: []sshreport.HostKeyReport{{KeyType: "ssh-ed25519", Algorithm: "Ed25519", SHA256Fingerprint: "SHA256:a"}}}
	components, _, _ := environmentParts(t, BuildEnvironment(list.All(),
		[]results.Record{{Kind: results.KindService, Service: service}}, nil,
		[]results.Record{machine("a", "/srv/app.crt", "/opt/one"), machine("b", "/etc/app.crt", "/opt/two")}, nil, "r.jsonl"))
	for ref, want := range map[string][]string{
		"library:/usr/lib/libssl.so.3@3.5.1":     {"/usr/lib/libssl.so.3 [a]", "/opt/one [a]", "/usr/lib/libssl.so.3 [b]", "/opt/two [b]"},
		"certificate:" + strings.Repeat("6", 64): {"/srv/app.crt [a]", "/etc/app.crt [b]"},
		"private-key:machine=a:/srv/key.pem":     {"/srv/key.pem [a]"},
		"private-key:machine=b:/srv/key.pem":     {"/srv/key.pem [b]"},
		"key:SHA256:a":                           {"/etc/ssh/key.pub [a]"},
		"key:SHA256:b":                           {"/etc/ssh/key.pub [b]"},
	} {
		if got := placesOf(components[ref]); !slices.Equal(got, want) {
			t.Errorf("%s is at %q, want %q", ref, got, want)
		}
	}
	// A place in a container keeps saying so.
	got := onMachine(&Evidence{Occurrences: []Occurrence{{Location: "/x", AdditionalContext: "Docker container shop"}}}, "a")
	if got.Occurrences[0].AdditionalContext != "a, Docker container shop" {
		t.Errorf("context %q", got.Occurrences[0].AdditionalContext)
	}
}
