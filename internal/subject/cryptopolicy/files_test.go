package cryptopolicy

import (
	"slices"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/cryptopolicyreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// Each section names only the policy files behind its own lists, and a file that belongs
// to none of them.
func TestFilesOf(t *testing.T) {
	const folder = "/etc/crypto-policies/back-ends/"
	policy := &cryptopolicyreport.Policy{Files: []string{folder + "opensslcnf.config", folder + "opensshserver.config", folder + "krb5.config", folder + "new.config"}}
	for protocol, want := range map[string]string{subject.ProtocolTLS: "opensslcnf", subject.ProtocolSSH: "opensshserver", subject.ProtocolMachine: "krb5"} {
		if got := filesOf(policy, protocol); !slices.Equal(got, []string{folder + want + ".config", folder + "new.config"}) {
			t.Errorf("%s: %q", protocol, got)
		}
	}
}
