package openssh_test

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensshreport"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/subject/list"
	"github.com/hordwise/hordwise/internal/subject/openssh"
)

func TestIsPoorKey(t *testing.T) {
	p := policy.Default(list.All())
	for _, c := range []struct {
		algorithm string
		bits      int
		poor      bool
	}{{"RSA", 1024, true}, {"RSA", 2048, false}, {"RSA", 4096, false}, {"Ed25519", 256, false}, {"DSA", 1024, true}, {"unknown", 0, true}} {
		verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseEndEntity, "key", certinfo.KeyPrimitives(c.algorithm, c.bits, ""))
		if got := openssh.IsPoorKey(verdict); got != c.poor {
			t.Errorf("%s %d: poor %v (%s: %s)", c.algorithm, c.bits, got, verdict.Classification, verdict.Reason())
		}
	}
}

// TestUsersByKind: a user with several keys of a kind counts once.
func TestUsersByKind(t *testing.T) {
	a := &opensshreport.AuthorizedKeys{UserKeys: []opensshreport.UserKey{{User: "a", Key: "Ed25519"}, {User: "a", Key: "Ed25519"},
		{User: "b", Key: "Ed25519"}, {User: "b", Key: "DSA"}}}
	got := openssh.UsersByKind(a)
	if got["Ed25519"] != "2" || got["DSA"] != "1" || len(got) != 2 {
		t.Errorf("users by kind: %v", got)
	}
}

// TestAdministratorsKeys: the administrators of Windows share a file of their own, which
// is named, and they are not counted as a user.
func TestAdministratorsKeys(t *testing.T) {
	const files = "in `.ssh/authorized_keys`"
	shared := opensshreport.UserKey{User: opensshreport.Administrators, File: `C:\s\administrators_authorized_keys`, Key: "Ed25519", Lines: []int{1, 2}}
	own := opensshreport.UserKey{User: "a", Key: "Ed25519", Lines: []int{1}}
	for _, c := range []struct {
		keys        opensshreport.AuthorizedKeys
		says, users string
	}{
		{opensshreport.AuthorizedKeys{Keys: 1, Users: 1, UserKeys: []opensshreport.UserKey{own}}, "1 key for 1 user, " + files, "1"},
		{opensshreport.AuthorizedKeys{Keys: 2, Users: 1, UserKeys: []opensshreport.UserKey{shared}}, "2 keys for administrators, in `C:\\s\\administrators_authorized_keys`", "administrators"},
		{opensshreport.AuthorizedKeys{Keys: 3, Users: 2, UserKeys: []opensshreport.UserKey{own, shared}},
			"1 key for 1 user, " + files + ", and 2 keys for administrators, in `C:\\s\\administrators_authorized_keys`", "1, and administrators"},
	} {
		if got := openssh.WhoseKeys(&c.keys, files); got != c.says {
			t.Errorf("got %q, want %q", got, c.says)
		}
		if got := openssh.UsersByKind(&c.keys)["Ed25519"]; got != c.users {
			t.Errorf("users %q, want %q", got, c.users)
		}
	}
}

// TestPartTitleNamesTheServerOnlyWhenThereAreSeveral.
func TestPartTitleNamesTheServerOnlyWhenThereAreSeveral(t *testing.T) {
	one := &machinereport.Report{SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config"}}}
	if got := openssh.PartTitle(one, one.SSHServers[0], "Host keys"); got != "Host keys" {
		t.Errorf("one server: %q", got)
	}
	two := &machinereport.Report{SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config"}, {Path: "/opt/ssh/sshd_config"}}}
	if got := openssh.PartTitle(two, two.SSHServers[1], "Host keys"); got != "Host keys (/opt/ssh/sshd_config)" {
		t.Errorf("two servers: %q", got)
	}
}
