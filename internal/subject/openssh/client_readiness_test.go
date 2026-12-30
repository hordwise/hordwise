package openssh

import (
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/opensshreport"
)

func TestSSHClientParts(t *testing.T) {
	report := &machinereport.Report{SSHClients: []opensshreport.Client{{
		Path: "/etc/ssh/ssh_config", Program: "/usr/bin/ssh", Version: "10.0",
		Overrides: []opensshreport.ClientOverride{{Condition: "Host old", Value: "curve25519-sha256"}},
	}}}
	parts := clientParts(report)
	if len(parts) != 1 || parts[0].PostQuantum != machinereport.ReadyYes {
		t.Fatalf("default list on 10.0: %+v", parts)
	}
	if want := "1 other setting applies only to some hosts"; !strings.Contains(parts[0].Why, want) {
		t.Errorf("why %q lacks %q", parts[0].Why, want)
	}

	report.SSHClients[0].KexSetting = "curve25519-sha256"
	if parts := clientParts(report); parts[0].PostQuantum != machinereport.ReadyNo {
		t.Errorf("a list with no post-quantum entry: %+v", parts)
	}
	report.SSHClients[0].Unreadable = "/etc/ssh/ssh_config"
	if parts := clientParts(report); len(parts) != 0 {
		t.Errorf("an unreadable file gives no answer: %+v", parts)
	}
}

// TestJudgedByConfig: the version-only answer for an ssh.exe whose
// configuration was read is left out, whatever the capitals or view.
func TestJudgedByConfig(t *testing.T) {
	report := &machinereport.Report{SSHClients: []opensshreport.Client{{Program: `C:\Windows\System32\OpenSSH\ssh.exe`}}}
	for path, want := range map[string]bool{
		`C:\Windows\System32\OpenSSH\ssh.exe`:  true,
		`c:\windows\system32\openssh\SSH.EXE`:  true,
		`C:\Windows\Sysnative\OpenSSH\ssh.exe`: true,
		`C:\Program Files\Git\usr\bin\ssh.exe`: false,
	} {
		if got := JudgedByConfig(report, path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}

// TestWindowsSSHClientParts: Microsoft's build is post-quantum only from 10.0.
func TestWindowsSSHClientParts(t *testing.T) {
	report := &machinereport.Report{SSHClients: []opensshreport.Client{{Path: "ssh_config", Program: "ssh.exe", Version: "9.5", WindowsBuild: true}}}
	if parts := clientParts(report); len(parts) != 1 || parts[0].PostQuantum != machinereport.ReadyNo {
		t.Errorf("9.5: %+v", parts)
	}
	// No setting gives 9.5 a post-quantum key exchange, whatever is set now.
	for _, setting := range []string{"", "curve25519-sha256"} {
		report.SSHClients[0].KexSetting = setting
		if part := clientParts(report)[0]; part.PostQuantum != machinereport.ReadyNo {
			t.Errorf("9.5 with KexAlgorithms %q: %+v", setting, part)
		}
	}
	report.SSHClients[0].Version, report.SSHClients[0].KexSetting = "10.0", ""
	if parts := clientParts(report); parts[0].PostQuantum != machinereport.ReadyYes {
		t.Errorf("10.0: %+v", parts)
	}
}

// TestClientPartsWording: the reason speaks of ssh, not sshd, and says where the
// setting is and how many others are for some hosts only.
func TestClientPartsWording(t *testing.T) {
	two := []opensshreport.ClientOverride{{Value: "a"}, {Value: "b"}}
	report := &machinereport.Report{SSHClients: []opensshreport.Client{
		{Version: "10.0", Overrides: two},
		{Version: "10.0", KexSetting: "ecdh-sha2-nistp256", KexSetIn: clientConfig},
		{Version: "9.5", WindowsBuild: true}}}
	parts := clientParts(report)
	if len(parts) != 3 {
		t.Fatalf("parts %+v", parts)
	}
	if why := parts[0].Why; !strings.HasPrefix(why, "ssh's default") || !strings.Contains(why, "2 other settings apply only to some hosts") || strings.Contains(why, "set in") {
		t.Errorf("why %q", why)
	}
	if why := parts[1].Why; !strings.HasSuffix(why, " (set in "+clientConfig+")") {
		t.Errorf("why %q", why)
	}
	if parts[0].Name != "OpenSSH client" || parts[2].Name != "Windows OpenSSH client" || parts[2].PostQuantum != machinereport.ReadyNo {
		t.Errorf("parts %+v", parts)
	}
}

// TestOverrideAnswer: what the hosts of a block get, which with "+", "-" and "^"
// depends on ssh's own list.
func TestOverrideAnswer(t *testing.T) {
	const offered, none, unknown = "post-quantum key establishment offered", "no post-quantum key establishment", "not known, as the version of ssh is not known"
	for _, test := range []struct {
		client        opensshreport.Client
		setting, want string
	}{
		{opensshreport.Client{Version: "10.0"}, "-mlkem*,sntrup*", none},
		{opensshreport.Client{Version: "10.0"}, "-mlkem768x25519-sha256", offered},
		{opensshreport.Client{Version: "10.0"}, "+ecdh-sha2-nistp256", offered},
		{opensshreport.Client{Version: "8.0"}, "+ecdh-sha2-nistp256", none},
		{opensshreport.Client{Version: "9.5", WindowsBuild: true}, "+ecdh-sha2-nistp256", none},
		{opensshreport.Client{}, "+ecdh-sha2-nistp256", unknown},
		{opensshreport.Client{}, "mlkem*", offered},
	} {
		if got := overrideAnswer(test.client, test.setting); got != test.want {
			t.Errorf("%s with %q: %s, want %s", test.client.Version, test.setting, got, test.want)
		}
	}
}

// TestPrimitivesOf: a program is judged by its own SSH answer, and by the key
// exchanges themselves when the policy file does not trust those.
func TestPrimitivesOf(t *testing.T) {
	report := &machinereport.Report{PQReadiness: &machinereport.PQReadiness{Parts: []machinereport.PQPart{
		{Protocol: machinereport.AnswerTLS, Path: "/a", PostQuantum: machinereport.ReadyNo},
		{Protocol: machinereport.AnswerSSH, Path: "/b", PostQuantum: machinereport.ReadyNo},
		{Protocol: machinereport.AnswerSSH, Path: "/a", PostQuantum: machinereport.ReadyYes},
		{Protocol: machinereport.AnswerSSH, Path: "/c", PostQuantum: machinereport.ReadyYes, NotTrusted: true, RestsOn: []string{"sntrup761"}},
		{Protocol: machinereport.AnswerSSH, Path: "/d", PostQuantum: machinereport.ReadyUnknown}}}}
	for path, want := range map[string]string{"/a": "pq", "/b": "none", "/c": "sntrup761", "/d": "", "/e": ""} {
		if got := strings.Join(primitivesOf(report, path, "pq", "none"), ","); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	if got := primitivesOf(&machinereport.Report{}, "/a", "pq", "none"); got != nil {
		t.Errorf("without answers: %v", got)
	}
}

// TestClientOrder: a server takes the first method on the client's list that it
// supports, which means that a client with a classical one first does not count as ready.
func TestClientOrder(t *testing.T) {
	const mlkem, sntrup = "supports ML-KEM, but tries classical first", "supports post-quantum key establishment, but tries classical first"
	for _, test := range []struct{ setting, version, want, why string }{
		{"^ecdh-sha2-nistp256", "10.5", machinereport.ReadyUnknown, mlkem}, // macOS 26
		{"^ecdh-sha2-nistp256", "9.0", machinereport.ReadyUnknown, sntrup},
		{"^ecdh-sha2-nistp256", "8.9", machinereport.ReadyNo, ""},
		{"^mlkem768x25519-sha256", "10.5", machinereport.ReadyYes, ""},
		{"^mlkem*", "10.5", machinereport.ReadyYes, ""},
		{"curve25519-sha256,mlkem768x25519-sha256", "10.5", machinereport.ReadyUnknown, mlkem},
		{"mlkem768x25519-sha256,curve25519-sha256", "10.5", machinereport.ReadyYes, ""},
		{"+ecdh-sha2-nistp256", "10.5", machinereport.ReadyYes, ""},
		{"+sntrup761x25519-sha512@openssh.com", "8.5", machinereport.ReadyUnknown, sntrup},
		{"-ecdh*", "10.5", machinereport.ReadyYes, ""},
		{"", "10.5", machinereport.ReadyYes, ""},
		{"curve25519-sha256", "10.5", machinereport.ReadyNo, ""},
	} {
		client := opensshreport.Client{Version: test.version}
		answer, why, _ := clientKexAnswer(client, test.setting)
		if answer != test.want || test.why != "" && why != test.why {
			t.Errorf("%q with %s: %s (%s), want %s (%s)", test.setting, test.version, answer, why, test.want, test.why)
		}
		if test.why != "" && overrideAnswer(client, test.setting) != test.why {
			t.Errorf("%q for some hosts: %s", test.setting, overrideAnswer(client, test.setting))
		}
	}
	// The server's order does not decide.
	if answer, why, _ := kexAnswer("^ecdh-sha2-nistp256", "10.5"); answer != machinereport.ReadyYes {
		t.Errorf("a server: %s (%s)", answer, why)
	}
}
