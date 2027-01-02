package tang

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/data/report/tangreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
)

// The secret parts of the sample keys: nothing of them may reach a report.
const secret = "THE-SECRET-PART"

const (
	exchangeKey  = `{"alg":"ECMR","crv":"P-521","d":"` + secret + `","key_ops":["deriveKey"],"kty":"EC","x":"AQID","y":"BAUG"}`
	signingKey   = `{"alg":"ES512","crv":"P-521","d":"` + secret + `","key_ops":["sign","verify"],"kty":"EC","x":"AQID","y":"BAUH"}`
	mlkemKey     = `{"alg":"ML-KEM-768","key_ops":["deriveKey"],"kty":"AKP","priv":"` + secret + `","pub":"AQID"}`
	tangdService = "[Service]\nExecStart=/usr/libexec/tangd /srv/tang keys\nExecStart=\nExecStart=/usr/libexec/tangd /var/db/other\n"
	tangdSocket  = "[Socket]\nListenStream=80\nAccept=true\n[Install]\nWantedBy=sockets.target\n"
)

// machine writes files under a folder that stands for the root of a machine.
func machine(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// scanned collects from a machine, and marks use if the running programs are given.
func scanned(root, os string, processes *processreport.Result) *machinereport.Report {
	report, work := &machinereport.Report{Machine: machinereport.Machine{OS: os}}, collecting.NewWorkspace()
	Collector{}.Collect(report, root, work)
	Collector{}.MarkUse(report, work, processes)
	return report
}

func TestParseKey(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		want tangreport.Key
	}{
		"exchange": {exchangeKey, tangreport.Key{Purpose: "exchange", Algorithm: "ECDH", Curve: "P-521", Bits: 521}},
		"signing":  {signingKey, tangreport.Key{Purpose: "signing", Algorithm: "ECDSA", Curve: "P-521", Bits: 521}},
		"ML-KEM":   {mlkemKey, tangreport.Key{Purpose: "exchange", Algorithm: "ML-KEM-768"}},
		"no alg":   {`{"kty":"EC","crv":"P-256","x":"AQ","y":"Ag","key_ops":["deriveKey"]}`, tangreport.Key{Purpose: "exchange", Algorithm: "ECDH", Curve: "P-256", Bits: 256}},
	} {
		got := parseKey([]byte(c.text))
		if len(got.Thumbprint) != 43 {
			t.Errorf("%s: thumbprint %q", name, got.Thumbprint)
		}
		got.Thumbprint = ""
		if got != c.want {
			t.Errorf("%s: got %+v", name, got)
		}
	}
	for _, text := range []string{"", "no", "[]", `{"kty":"RSA"}`, `{"kty":"EC","alg":"ECMR","crv":"P-521"}`, `{"kty":"EC","alg":"ECMR","crv":"P-1","x":"A","y":"A"}`,
		`{"kty":"AKP","alg":"ML-KEM-768"}`, `{"kty":"AKP","alg":"ML-DSA-65","pub":"A"}`, `{"d":"` + secret + `"`, `{"kty":{"d":"` + secret + `"}}`} {
		if got := parseKey([]byte(text)); got.NotRead == "" || got.Algorithm != "" || strings.Contains(got.NotRead, secret) {
			t.Errorf("%s: got %+v", text, got)
		}
	}
}

// TestThumbprint: the name is the one Tang gives the key's file. The expected one is from
// printf '{"crv":"P-521","kty":"EC","x":"AQID","y":"BAUG"}' | sha256sum, in base64url.
func TestThumbprint(t *testing.T) {
	if got := parseKey([]byte(exchangeKey)).Thumbprint; got != "OoLNbM90fxq1e8Sr0zcyvbj811mtVpzrlvAHqJe3YyI" {
		t.Errorf("got %s", got)
	}
}

// TestDebianServer: the service file of Debian's and Ubuntu's packages (tang 16-1 and 15-3ubuntu1,
// read 2027-01-02) names another folder than Red Hat's.
func TestDebianServer(t *testing.T) {
	const service = "[Unit]\nDescription=Tang Server\nDocumentation=man:tang(8)\n\n[Service]\nStandardInput=socket\nStandardOutput=socket\n" +
		"StandardError=journal\nExecStart=/usr/libexec/tangd /var/lib/tang\nUser=_tang\nGroup=_tang\n"
	server := scanned(machine(t, map[string]string{"usr/lib/systemd/system/tangd@.service": service, "usr/lib/systemd/system/tangd.socket": tangdSocket,
		"var/lib/tang/a.jwk": exchangeKey}), "linux", nil).TangServer
	if server == nil || server.Folder != "/var/lib/tang" || len(server.Keys) != 1 {
		t.Errorf("got %+v", server)
	}
}

// TestSecretIsNeverKept: no part of a secret is in the report, whether its key is understood
// or not.
func TestSecretIsNeverKept(t *testing.T) {
	report := scanned(machine(t, map[string]string{
		"var/db/tang/a.jwk": exchangeKey, "var/db/tang/b.jwk": signingKey, "var/db/tang/.c.jwk": mlkemKey,
		"var/db/tang/d.jwk": `{"kty":"EC","d":"` + secret + `"}`, "var/db/tang/e.jwk": `{"d":"` + secret,
		"var/db/tang/f.jwk": `{"kty":"oct","k":"` + secret + `","d":["` + secret + `"]}`,
	}), "linux", nil)
	if report.TangServer == nil || len(report.TangServer.Keys) != 6 {
		t.Fatalf("got %+v", report.TangServer)
	}
	text, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(text), secret) {
		t.Errorf("the secret is in the report: %s", text)
	}
}

func TestLinuxServer(t *testing.T) {
	files := map[string]string{
		"usr/lib/systemd/system/tangd@.service": tangdService, "usr/lib/systemd/system/tangd.socket": tangdSocket,
		"var/db/other/b.jwk": exchangeKey, "var/db/other/.a.jwk": exchangeKey, "var/db/other/c.txt": signingKey,
		"var/db/tang/old.jwk": exchangeKey, // not the folder that the service names
	}
	server := scanned(machine(t, files), "linux", nil).TangServer
	if server == nil || server.Program != "/usr/libexec/tangd" || server.Folder != "/var/db/other" || server.Use != "" {
		t.Fatalf("got %+v", server)
	}
	names := []string{}
	for _, k := range server.Keys {
		names = append(names, k.File)
		if k.Replaced != strings.Contains(k.File, "/.") {
			t.Errorf("%s: replaced %v", k.File, k.Replaced)
		}
	}
	if !slices.Equal(names, []string{"/var/db/other/b.jwk", "/var/db/other/.a.jwk"}) { // the one in use first
		t.Errorf("got %v", names)
	}
	// Installed, with no keys yet.
	server = scanned(machine(t, map[string]string{"usr/lib/systemd/system/tangd@.service": tangdService}), "linux", nil).TangServer
	if server == nil || len(server.Keys) != 0 || server.NotRead != "" {
		t.Errorf("no keys: got %+v", server)
	}
	if server := scanned(t.TempDir(), "linux", nil).TangServer; server != nil {
		t.Errorf("no Tang: got %+v", server)
	}
	if server := scanned(machine(t, files), "windows", nil).TangServer; server != nil {
		t.Errorf("on Windows: got %+v", server)
	}
}

func TestFreeBSDServer(t *testing.T) {
	files := map[string]string{"usr/local/libexec/tangd": "", "usr/local/db/keys/a.jwk": exchangeKey,
		"etc/rc.conf": "tangd_enable=\"YES\"\ntangd_jwkdir=\"/usr/local/db/keys\" # moved\n"}
	server := scanned(machine(t, files), "freebsd", &processreport.Result{}).TangServer
	if server == nil || server.Folder != "/usr/local/db/keys" || len(server.Keys) != 1 || server.Use != machinereport.UseSetToStart {
		t.Errorf("got %+v", server)
	}
	delete(files, "etc/rc.conf")
	server = scanned(machine(t, files), "freebsd", &processreport.Result{}).TangServer
	if server == nil || server.Folder != usualFolder || server.Use != machinereport.UseSwitchedOff {
		t.Errorf("not switched on: got %+v", server)
	}
}

// TestUse: systemd usually listens for Tang, but the same port can be another program's.
func TestUse(t *testing.T) {
	files := map[string]string{"usr/lib/systemd/system/tangd@.service": tangdService, "usr/lib/systemd/system/tangd.socket": tangdSocket,
		"run/systemd/system/x": ""} // systemd is running
	local := map[string]string{"usr/lib/systemd/system/tangd@.service": tangdService, "usr/lib/systemd/system/tangd.socket": "[Socket]\nListenStream=127.0.0.1:80\n"}
	for name, c := range map[string]struct {
		files     map[string]string
		processes processreport.Result
		use       string
		ports     []int
	}{
		"stopped":          {files, processreport.Result{}, machinereport.UseSwitchedOff, []int{}},
		"through systemd":  {files, processreport.Result{Processes: []processreport.Process{{Program: "/usr/lib/systemd/systemd", Ports: []int{80, 9090}}}}, machinereport.UseListening, []int{80}},
		"another program":  {files, processreport.Result{Processes: []processreport.Process{{Program: "/usr/sbin/httpd", Ports: []int{80}}}}, machinereport.UseSwitchedOff, []int{}},
		"by itself":        {files, processreport.Result{Processes: []processreport.Process{{Program: "/usr/libexec/tangd", Ports: []int{7500}}}}, machinereport.UseListening, []int{7500}},
		"no port":          {files, processreport.Result{Processes: []processreport.Process{{Program: "/usr/libexec/tangd"}}}, machinereport.UseRunning, []int{}},
		"owner not known":  {files, processreport.Result{Unread: []processreport.Process{{Ports: []int{80}}}}, "", []int{}},
		"only this server": {local, processreport.Result{}, "", []int{}},
	} {
		server := scanned(machine(t, c.files), "linux", &c.processes).TangServer
		if server == nil || server.Use != c.use || !reflect.DeepEqual(server.Ports, c.ports) {
			t.Errorf("%s: got %+v", name, server)
		}
	}
}

func FuzzParseKey(f *testing.F) {
	for _, text := range []string{exchangeKey, signingKey, mlkemKey, `{"kty":"EC"}`, `{`} {
		f.Add([]byte(text))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		key := parseKey(data)
		if (key.Algorithm == "") == (key.NotRead == "") || (key.Algorithm == "") != (key.Thumbprint == "") {
			t.Errorf("neither read nor refused: %+v", key)
		}
	})
}
