package rustdesk

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
)

// The program's two files, as version 1.5.5 writes them, with made-up values.
const (
	sampleOptions = "rendezvous_server = 'hbbs.example.com:21116'\nnat_type = 1\nserial = 0\n\n[options]\n" +
		"custom-rendezvous-server = 'hbbs.example.com'\ndirect-server = 'Y'\ndirect-access-port = '21120'\n"
	sampleKey = "enc_id = 'SECRET-ID'\npassword = 'SECRET-PASSWORD'\nsalt = 'SECRET-SALT'\nkey_pair = [\n    [\n    199,\n    7,\n],\n    [\n    42,\n],\n]\nkey_confirmed = true\n"
	noKey     = "enc_id = 'SECRET-ID'\nkey_pair = [\n    [],\n    [],\n]\nkey_confirmed = false\n"
)

var serverKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("SECRET"), 11)[:64])

// scan collects from a folder with these files.
func scan(t *testing.T, system string, files map[string]string, processes *processreport.Result) *machinereport.Report {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		place := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(place), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(place, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report := &machinereport.Report{Machine: machinereport.Machine{OS: system}}
	Collector{}.Collect(report, root, nil)
	Collector{}.MarkUse(report, nil, processes)
	return report
}

func TestComputer(t *testing.T) {
	t.Parallel()
	for system, folders := range map[string][2]string{
		"linux":  {"/root/.config/rustdesk/", "/home/ann/.config/rustdesk/"},
		"darwin": {"/var/root/Library/Preferences/com.carriez.RustDesk/", "/Users/ann/Library/Preferences/com.carriez.RustDesk/"},
	} {
		report := scan(t, system, map[string]string{
			folders[0] + "RustDesk.toml": sampleKey, folders[0] + "RustDesk2.toml": sampleOptions,
			folders[1] + "RustDesk.toml": noKey,
		}, nil)
		got := report.RustDesk
		if got == nil || len(got.Settings) != 2 || len(got.Session) != 2 || len(got.Keys) != 1 || got.ProgramUse != "" {
			t.Fatalf("%s: got %+v", system, got)
		}
		if want := (rustdeskreport.Settings{File: folders[0] + "RustDesk2.toml", DirectAccess: true, Port: 21120}); got.Settings[0] != want {
			t.Errorf("%s: got %+v", system, got.Settings[0])
		}
		if want := (rustdeskreport.Settings{File: folders[1] + "RustDesk2.toml"}); got.Settings[1] != want {
			t.Errorf("%s: without options: got %+v", system, got.Settings[1])
		}
		if want := (rustdeskreport.Key{File: folders[0] + "RustDesk.toml", Kind: "computer", Algorithm: "Ed25519"}); got.Keys[0] != want {
			t.Errorf("%s: got %+v", system, got.Keys[0])
		}
		if text, err := json.Marshal(report); err != nil || strings.Contains(string(text), "SECRET") || strings.Contains(string(text), "199") {
			t.Errorf("%s: a secret is in the report: %s, %v", system, text, err)
		}
	}
}

// The service's settings on Windows, with the paths written as Windows does.
func TestWindows(t *testing.T) {
	t.Setenv("SystemDrive", "") // the folder of the test stands for the drive
	const folder = "/Windows/ServiceProfiles/LocalService/AppData/Roaming/RustDesk/config/"
	got := scan(t, "windows", map[string]string{folder + "RustDesk.toml": sampleKey, "/Users/ann/AppData/Roaming/RustDesk/config/RustDesk2.toml": sampleOptions}, nil).RustDesk
	if got == nil || len(got.Settings) != 2 || len(got.Keys) != 1 {
		t.Fatalf("got %+v", got)
	}
	if want := (rustdeskreport.Settings{File: `\Users\ann\AppData\Roaming\RustDesk\config\RustDesk2.toml`, DirectAccess: true, Port: 21120}); got.Settings[1] != want {
		t.Errorf("got %+v", got.Settings[1])
	}
	if want := strings.ReplaceAll(folder, "/", `\`) + "RustDesk.toml"; got.Keys[0].File != want {
		t.Errorf("got %+v", got.Keys[0])
	}
}

func TestServer(t *testing.T) {
	t.Parallel()
	const unit = "[Service]\nExecStart=/usr/bin/hbbs\nWorkingDirectory=/srv/rd/\n"
	for name, c := range map[string]struct {
		system string
		files  map[string]string
		want   string
	}{
		"its service's folder": {"linux", map[string]string{"/usr/lib/systemd/system/rustdesk-hbbs.service": unit, "/srv/rd/id_ed25519": serverKey}, "/srv/rd/id_ed25519"},
		"the usual folder":     {"linux", map[string]string{"/var/lib/rustdesk-server/id_ed25519": serverKey + "\n"}, "/var/lib/rustdesk-server/id_ed25519"},
		"FreeBSD":              {"freebsd", map[string]string{"/var/db/rustdesk-server/id_ed25519": serverKey}, "/var/db/rustdesk-server/id_ed25519"},
		"another key":          {"linux", map[string]string{"/opt/rustdesk/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\n"}, ""},
		"nothing":              {"linux", nil, ""},
	} {
		report := scan(t, c.system, c.files, nil)
		if c.want == "" {
			if report.RustDesk != nil {
				t.Errorf("%s: got %+v", name, report.RustDesk)
			}
			continue
		}
		got := report.RustDesk
		if got == nil || len(got.Keys) != 1 || got.Keys[0] != (rustdeskreport.Key{File: c.want, Kind: "server", Algorithm: "Ed25519"}) || len(got.Session) != 0 {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

// Direct access is on only if the option says so and the service is not stopped.
func TestParseSettings(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]int{
		"[options]\ndirect-server = 'Y'\n":                                 21118,
		"[options]\n\"direct-server\" = \"Y\"\ndirect-access-port = \"5\"": 5,
		"[options]\ndirect-server = 'Y'\ndirect-access-port = 'x'\n":       21118,
		"[options]\ndirect-server = 'Y'\ndirect-access-port = '99999'\n":   21118,
		"[options]\ndirect-server = 'Y'\nstop-service = 'Y'\n":             0,
		"[options]\ndirect-server = 'N'\n":                                 0,
		"[options]\ndirect-access-port = '21120'\n":                        0,
		"direct-server = 'Y'\n[options]\n[other]\ndirect-server = 'Y'\n":   0,
		"": 0,
	} {
		if got := parseSettings([]byte(text)); got.Port != scalar.Port(want) || got.DirectAccess != (want != 0) {
			t.Errorf("%q: got %+v", text, got)
		}
	}
}

func TestMarkUse(t *testing.T) {
	t.Parallel()
	running := func(programs ...string) *processreport.Result {
		result := &processreport.Result{}
		for _, program := range programs {
			result.Processes = append(result.Processes, processreport.Process{Program: program})
		}
		return result
	}
	files := map[string]string{"/root/.config/rustdesk/RustDesk2.toml": sampleOptions, "/var/lib/rustdesk-server/id_ed25519": serverKey}
	got := scan(t, "linux", files, running("/usr/share/rustdesk/rustdesk")).RustDesk
	if got.ProgramUse != machinereport.UseRunning || got.ServerUse != machinereport.UseNotSeen {
		t.Errorf("the program alone: %+v", got)
	}
	got = scan(t, "linux", nil, running("/usr/bin/rustdesk")).RustDesk
	if got == nil || got.ProgramUse != machinereport.UseRunning || got.ServerUse != "" || len(got.Session) != 2 {
		t.Errorf("no settings: %+v", got)
	}
	got = scan(t, "linux", nil, running("/opt/x/hbbs")).RustDesk
	if got == nil || got.ServerUse != machinereport.UseRunning || got.ProgramUse != "" || len(got.Session) != 0 {
		t.Errorf("a server with no key found: %+v", got)
	}
	if got = scan(t, "linux", nil, running("/usr/bin/other")).RustDesk; got != nil {
		t.Errorf("neither: %+v", got)
	}
}

// A file that only root may read is listed, and is a problem of the scan.
func TestNotAllowed(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("root may read everything, and Windows has no such mode")
	}
	root := t.TempDir()
	folder := filepath.Join(root, "var/lib/rustdesk-server")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, serverKeyFile), []byte(serverKey), 0); err != nil {
		t.Fatal(err)
	}
	report := &machinereport.Report{Machine: machinereport.Machine{OS: "linux"}}
	if (Collector{}).Collect(report, root, nil); report.RustDesk == nil || report.RustDesk.Keys[0].NotRead != "only root may read it" || len(report.FilesNotRead) != 1 {
		t.Errorf("got %+v, %+v", report.RustDesk, report.FilesNotRead)
	}
}

func FuzzFiles(f *testing.F) {
	for _, text := range []string{sampleOptions, sampleKey, noKey, serverKey} {
		f.Add([]byte(text))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if got := parseSettings(data); got.DirectAccess != (got.Port > 0) || got.Port > 65535 {
			t.Errorf("got %+v", got)
		}
		isServerKey(data)
	})
}
