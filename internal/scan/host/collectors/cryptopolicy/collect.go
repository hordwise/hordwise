// Package cryptopolicy reads Red Hat's system-wide crypto policy into the report,
// for the subject of the same name: this machine's (this file) and those of images
// and containers (containers.go). Package policyfiles reads the files themselves.
package cryptopolicy

import (
	"strings"

	"github.com/hordwise/hordwise/internal/data/catalogue"
	"github.com/hordwise/hordwise/internal/data/report/cryptopolicyreport"
	"github.com/hordwise/hordwise/internal/data/report/kerberosreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/policyfiles"
	"github.com/hordwise/hordwise/internal/scan/host/problem"
)

// Collector reads the crypto policies. It holds nothing.
type Collector struct{}

var (
	_ collecting.Collecting = Collector{}
	_ collecting.Started    = Collector{}
	_ collecting.Pathed     = Collector{}
	_ collecting.Unused     = Collector{}
)

// Collect reads the crypto policy and puts it in the report. A system
// without crypto policies (Debian, for example) has none, and the report has
// no such part.
func (Collector) Collect(report *machinereport.Report, root string, _ *collecting.Workspace) {
	policy, err := policyfiles.Read(root)
	if err != nil {
		report.Problems = append(report.Problems, problem.CouldNot("read the crypto policy", err))
	}
	if policy != nil {
		report.CryptoPolicy = describe(policy)
	}
}

// orEmpty turns nil into an empty list, so the JSON shows [] rather than
// null.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// describe turns the crypto policy's settings into lists of
// algorithms named as the network scan names them, with their primitives.
// (They are classified later, with everything else.)
func describe(policy *policyfiles.Policy) *cryptopolicyreport.Policy {
	described := &cryptopolicyreport.Policy{
		Name: policy.Name, Base: policy.Base, SubPolicies: policy.SubPolicies,
		TLSVersions: []settingreport.Algorithm{}, TLSGroups: []settingreport.Algorithm{}, TLSSignatureSchemes: []settingreport.Algorithm{},
		SSHServerKeyEstablishment: []settingreport.Algorithm{}, SSHServerHostKeys: []settingreport.Algorithm{}, Files: []string{},
		GnuTLSGroups: []settingreport.Algorithm{}, NSSGroups: []settingreport.Algorithm{}, LibsshKeyEstablishment: []settingreport.Algorithm{}, SSHClientKeyEstablishment: []settingreport.Algorithm{},
		GnuTLSSet: policy.GnuTLSGroupsSet, NSSSet: policy.NSSAllowedSet,
		KerberosTypes: []settingreport.Algorithm{}, KerberosSet: policy.KerberosSet,
		LibsshSet: policy.LibsshKeyEstablishmentSet, SSHClientSet: policy.SSHClientKexSet,
	}
	if described.SubPolicies == nil {
		described.SubPolicies = []string{}
	}

	if policy.OpenSSLSettingsFile != "" {
		described.Files = append(described.Files, policy.OpenSSLSettingsFile)
		names, primitives := tlsreport.VersionsBetween(policy.TLSMinProtocol, policy.TLSMaxProtocol)
		for i, name := range names {
			described.TLSVersions = append(described.TLSVersions, settingreport.Algorithm{Name: name, Primitives: primitives[i]})
		}
		seen := map[string]bool{} // aliases ("x25519_mlkem768") repeat a group
		for _, name := range policy.TLSGroups {
			canonical, primitives, _ := tlsreport.GroupByName(name)
			if !seen[canonical] {
				seen[canonical] = true
				described.TLSGroups = append(described.TLSGroups, settingreport.Algorithm{Name: canonical, Primitives: orEmpty(primitives)})
			}
		}
		if !policy.TLSGroupsSet {
			described.TLSGroupsNote = "not set by the policy: OpenSSL's own default groups apply"
		}
		for _, name := range policy.TLSSignatures {
			canonical, primitives, _ := tlsreport.SignatureSchemeByName(name)
			if !seen[canonical] {
				seen[canonical] = true
				described.TLSSignatureSchemes = append(described.TLSSignatureSchemes, settingreport.Algorithm{Name: canonical, Primitives: orEmpty(primitives)})
			}
		}
	}

	if policy.SSHSettingsFile != "" {
		described.Files = append(described.Files, policy.SSHSettingsFile)
		for _, name := range policy.SSHServerKeyEstablishment {
			described.SSHServerKeyEstablishment = append(described.SSHServerKeyEstablishment,
				settingreport.Algorithm{Name: name, Primitives: orEmpty(sshreport.KeyEstablishmentPrimitives(name))})
		}
		for _, name := range policy.SSHServerHostKeys {
			described.SSHServerHostKeys = append(described.SSHServerHostKeys,
				settingreport.Algorithm{Name: name, Primitives: orEmpty(sshreport.HostKeyAlgorithmPrimitives(name))})
		}
	}

	// GnuTLS writes "GROUP-X25519-MLKEM768", which the TLS tables know as
	// "X25519MLKEM768".
	if policy.GnuTLSSettingsFile != "" {
		described.Files = append(described.Files, policy.GnuTLSSettingsFile)
		for _, name := range policy.GnuTLSGroups {
			short := strings.TrimPrefix(name, "GROUP-")
			if catalogue.NamesKEM(short) {
				short = strings.ReplaceAll(short, "-", "")
			}
			canonical, primitives, _ := tlsreport.GroupByName(short)
			described.GnuTLSGroups = append(described.GnuTLSGroups, settingreport.Algorithm{Name: canonical, Primitives: orEmpty(primitives)})
		}
	}
	// NSS's allow list holds all kinds of algorithms; only the key exchange
	// groups are kept.
	if policy.NSSSettingsFile != "" {
		described.Files = append(described.Files, policy.NSSSettingsFile)
		for _, name := range policy.NSSAllowed {
			if canonical, primitives, found := tlsreport.GroupByName(name); found {
				described.NSSGroups = append(described.NSSGroups, settingreport.Algorithm{Name: canonical, Primitives: orEmpty(primitives)})
			}
		}
	}
	if policy.LibsshSettingsFile != "" {
		described.Files = append(described.Files, policy.LibsshSettingsFile)
		for _, name := range policy.LibsshKeyEstablishment {
			described.LibsshKeyEstablishment = append(described.LibsshKeyEstablishment,
				settingreport.Algorithm{Name: name, Primitives: orEmpty(sshreport.KeyEstablishmentPrimitives(name))})
		}
	}
	if policy.SSHClientSettingsFile != "" {
		described.Files = append(described.Files, policy.SSHClientSettingsFile)
		for _, name := range policy.SSHClientKeyEstablishment {
			described.SSHClientKeyEstablishment = append(described.SSHClientKeyEstablishment,
				settingreport.Algorithm{Name: name, Primitives: orEmpty(sshreport.KeyEstablishmentPrimitives(name))})
		}
	}
	if policy.KerberosSettingsFile != "" {
		described.Files = append(described.Files, policy.KerberosSettingsFile)
		for _, name := range policy.KerberosTypes {
			usual, primitives := kerberosreport.Type(name)
			described.KerberosTypes = append(described.KerberosTypes, settingreport.Algorithm{Name: usual, Primitives: primitives})
		}
	}
	return described
}
