package cbom

import (
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensshreport"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// keysReport is a machine with a private key of each kind that the CBOM tells apart.
func keysReport() machinereport.Report {
	rsa := certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}
	certificate := func(digit, store, location, provider string) certreport.MachineCertificate {
		return certreport.MachineCertificate{Store: store, Subject: "CN=" + digit, SHA256Fingerprint: strings.Repeat(digit, 64),
			PublicKey: rsa, KeyLocation: location, KeyProvider: provider}
	}
	inContainer := certificate("5", "/etc/web.crt", certreport.KeyInFile, "/etc/web.key")
	inContainer.Container = "Docker container shop"
	return machinereport.Report{
		Certificates: []certreport.MachineCertificate{
			certificate("1", "/etc/web.crt", certreport.KeyInFile, "/etc/web.key"),
			certificate("2", "/etc/renewed.crt", certreport.KeyInFile, "/etc/web.key"), // the same key again
			certificate("3", "/etc/both.pem", certreport.KeyInFile, "/etc/both.pem"),
			certificate("4", "/etc/alone.crt", "no key file found next to it", ""),
			inContainer,
			certificate("6", `HKLM\MY`, certreport.KeyInTPM, "Microsoft Platform Crypto Provider"),
			certificate("6", `HKCU\MY`, certreport.KeyInTPM, "Microsoft Platform Crypto Provider"), // in a second store
			certificate("7", `HKLM\MY`, "none on this machine", ""),
			certificate("8", "/etc/old.crt", certreport.KeyInFile, ""), // a damaged record
		},
		SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config", HostKeys: []opensshreport.HostKey{
			{Path: "/etc/ssh/host", Type: "ssh-ed25519", Kind: "Ed25519", SHA256Fingerprint: "SHA256:host"},
			{Path: "/etc/ssh/agent.pub", Type: "ssh-ed25519", Kind: "Ed25519", SHA256Fingerprint: "SHA256:agent"},
			{Path: "/etc/ssh/unread", Note: "public key file /etc/ssh/unread.pub could not be read"},
		}}},
	}
}

// linksOf gives the references a key points at, in order.
func linksOf(c Component) []string {
	refs := []string{}
	for _, link := range c.CryptoProperties.RelatedCryptoMaterialProperties.RelatedCryptographicAssets {
		refs = append(refs, link.Type+" "+link.Ref)
	}
	slices.Sort(refs)
	return refs
}

// TestPrivateKeys: each private key the scan knows of is a component of its own,
// with its place, linked to its public half. One that was not found has none.
func TestPrivateKeys(t *testing.T) {
	report := keysReport()
	got := map[string]Component{}
	public := map[string]Component{}
	for _, c := range BuildHost(list.All(), &report).Components {
		if strings.HasPrefix(c.BOMRef, "private-key:") {
			got[c.BOMRef] = c
		}
		public[c.BOMRef] = c
	}
	both := func(digit string) []string {
		return []string{"algorithm algorithm:RSA-2048", "certificate certificate:" + strings.Repeat(digit, 64), "publicKey key:" + strings.Repeat(digit, 64)}
	}
	tpm := "private-key:" + strings.Repeat("6", 64) + "@TPM"
	want := map[string]struct{ places, links []string }{
		"private-key:/etc/web.key":                      {[]string{"/etc/web.key"}, append(both("1"), both("2")[1:]...)},
		"private-key:/etc/both.pem":                     {[]string{"/etc/both.pem"}, both("3")},
		"private-key:Docker container shop/etc/web.key": {[]string{"/etc/web.key [Docker container shop]"}, both("5")},
		tpm:                         {[]string{}, both("6")},
		"private-key:/etc/ssh/host": {[]string{"/etc/ssh/host"}, []string{"algorithm algorithm:Ed25519", "publicKey key:SHA256:host"}},
	}
	for ref, w := range want {
		c, found := got[ref]
		if !found {
			t.Errorf("no component %s", ref)
			continue
		}
		slices.Sort(w.links)
		if kind := c.CryptoProperties.RelatedCryptoMaterialProperties.Type; kind != "private-key" {
			t.Errorf("%s is a %s", ref, kind)
		}
		if places := placesOf(c); !slices.Equal(places, w.places) {
			t.Errorf("%s is at %q, want %q", ref, places, w.places)
		}
		if links := linksOf(c); !slices.Equal(links, w.links) {
			t.Errorf("%s points at %q, want %q", ref, links, w.links)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d private keys, want %d: %v", len(got), len(want), keys(got))
	}
	// A key with no path says where it is held, once, though two stores have its certificate.
	held := []Property{{"hordwise:private-key-held-in", "TPM"}, {"hordwise:private-key-provider", "Microsoft Platform Crypto Provider"}}
	if !slices.Equal(got[tpm].Properties, held) {
		t.Errorf("the key in the TPM has %v", got[tpm].Properties)
	}
	// The public half says where the public file is, and never the private one.
	for ref, place := range map[string]string{"key:SHA256:host": "/etc/ssh/host.pub", "key:SHA256:agent": "/etc/ssh/agent.pub"} {
		if places := placesOf(public[ref]); !slices.Equal(places, []string{place}) {
			t.Errorf("%s is at %q, want %q", ref, places, place)
		}
	}
}

// TestPrivateKeysAreEachMachinesOwn: two machines with the same certificate share
// it, but each has a private key of its own, and depends on that one alone.
func TestPrivateKeysAreEachMachinesOwn(t *testing.T) {
	bom := BuildEnvironment(list.All(), nil, nil,
		[]results.Record{machineRecord("a", keysReport()), machineRecord("b", keysReport())}, nil, "r.jsonl")
	components, dependencies, _ := environmentParts(t, bom)
	certificate := "certificate:" + strings.Repeat("1", 64)
	for _, name := range []string{"a", "b"} {
		for _, rest := range []string{"/etc/web.key", "/etc/ssh/host", strings.Repeat("6", 64) + "@TPM"} {
			ref := "private-key:machine=" + name + ":" + rest
			if _, found := components[ref]; !found {
				t.Errorf("no component %s", ref)
			}
			if !slices.Contains(dependencies["machine:machine="+name], ref) {
				t.Errorf("machine %s does not depend on %s", name, ref)
			}
		}
		if links := linksOf(components["private-key:machine="+name+":/etc/web.key"]); !slices.Contains(links, "certificate "+certificate) {
			t.Errorf("the key of %s points at %q", name, links)
		}
	}
	// Every link leads to a component.
	for ref, c := range components {
		if c.CryptoProperties == nil || c.CryptoProperties.RelatedCryptoMaterialProperties == nil {
			continue
		}
		for _, link := range c.CryptoProperties.RelatedCryptoMaterialProperties.RelatedCryptographicAssets {
			if _, found := components[link.Ref]; !found {
				t.Errorf("%s points at %s, which is not there", ref, link.Ref)
			}
		}
	}
}
