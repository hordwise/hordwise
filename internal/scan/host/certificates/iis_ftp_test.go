package certificates

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/util/xmltext"
)

// iisConfig is the part that matters of a real applicationHost.config, from
// Windows Server 2028 preview, with more sites added by hand.
const iisConfig = `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
    <configSections><section name="sites" /></configSections>
    <system.applicationHost>
        <sites>
            <site name="Default Web Site" id="1">
                <bindings>
                    <binding protocol="http" bindingInformation="*:80:" />
                    <binding protocol="https" bindingInformation="*:443:" />
                </bindings>
            </site>
            <site name="Files" id="2" serverAutoStart="true">
                <bindings>
                    <binding protocol="ftp" bindingInformation="*:21:" />
                    <binding protocol="ftp" bindingInformation="*:990:" />
                    <binding protocol="ftp" bindingInformation="[::1]:2121:files.example.test" />
                    <binding protocol="http" bindingInformation="*:81:" />
                    <binding protocol="ftp" bindingInformation="odd" />
                    <binding protocol="ftp" bindingInformation="*:99999:" />
                </bindings>
                <ftpServer><security><ssl serverCertHash="69150cfef9f6692c86363e4e9a6ec239b7848627" /></security></ftpServer>
            </site>
            <site name="Inherits" id="3">
                <bindings><binding protocol="ftp" bindingInformation="*:2122:" /></bindings>
                <ftpServer><security><ssl controlChannelPolicy="SslAllow" /></security></ftpServer>
            </site>
            <site name="Plain" id="4">
                <bindings><binding protocol="ftp" bindingInformation="*:2123:" /></bindings>
                <ftpServer><security><ssl serverCertHash="" /></security></ftpServer>
            </site>
            <site name="Not a hash" id="5">
                <bindings><binding protocol="ftp" bindingInformation="*:2124:" /></bindings>
                <ftpServer><security><ssl serverCertHash="6915" /></security></ftpServer>
            </site>
            <siteDefaults>DEFAULTS</siteDefaults>
        </sites>
    </system.applicationHost>
</configuration>`

const shownFolder = `C:\Windows\System32\inetsrv\config`

// readFTP writes the given files into an empty folder and reads it.
func readFTP(t *testing.T, files map[string]string) (*Result, []WindowsBinding) {
	t.Helper()
	folder := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result := &Result{}
	return result, result.readIISFTP(folder, shownFolder)
}

func TestIISFTP(t *testing.T) {
	const hash = "69150CFEF9F6692C86363E4E9A6EC239B7848627"
	binding := func(hash, site string, port int, portText string) WindowsBinding {
		return WindowsBinding{Service: "IIS FTP", Thumbprint: hash, Port: port,
			Where: shownFolder + `\applicationHost.config (site ` + site + `, port ` + portText + `)`}
	}
	files := []WindowsBinding{binding(hash, "Files", 21, "21"), binding(hash, "Files", 990, "990"), binding(hash, "Files", 2121, "2121")}

	for name, test := range map[string]struct {
		defaults string
		want     []WindowsBinding
	}{
		"no default certificate": {"", files},
		// A site that sets no certificate has the default; one that sets
		// an empty one has none.
		"a default certificate": {`<ftpServer><security><ssl serverCertHash="` + strings.Repeat("AB", 20) + `" /></security></ftpServer>`,
			append(files[:3:3], binding(strings.Repeat("AB", 20), "Inherits", 2122, "2122"))},
	} {
		result, got := readFTP(t, map[string]string{
			"applicationHost.config": strings.Replace(iisConfig, "DEFAULTS", test.defaults, 1),
			"redirection.config":     `<configuration><configurationRedirection /></configuration>`,
		})
		if !reflect.DeepEqual(got, test.want) || len(result.Problems)+len(result.NotRead) != 0 {
			t.Errorf("%s: got %+v, problems %q %v", name, got, result.Problems, result.NotRead)
		}
	}

	// Every port reaches the certificate, and one that is gone is a problem.
	result := &Result{Certificates: []Own{{Owner: "machine", Thumbprint: hash}}}
	result.AttachWindowsServices(append(files[:3:3], binding(strings.Repeat("AB", 20), "Inherits", 2122, "2122")))
	if len(result.Certificates[0].Services) != 3 || len(result.Problems) != 1 || !strings.Contains(result.Problems[0], "site Inherits") {
		t.Errorf("got %+v, problems %q", result.Certificates[0].Services, result.Problems)
	}
}

func TestIISFTPNotRead(t *testing.T) {
	// No IIS: nothing to say.
	if result, got := readFTP(t, nil); len(got)+len(result.Problems)+len(result.NotRead) != 0 {
		t.Errorf("without IIS: %+v %+v", got, result)
	}
	// Settings shared by several servers are elsewhere; the local ones do not count.
	result, got := readFTP(t, map[string]string{"applicationHost.config": iisConfig,
		"redirection.config": `<configuration><configurationRedirection enabled="true" path="\\files\iis" userName="reader" password="secret" /></configuration>`})
	if len(got) != 0 || len(result.Problems) != 1 || !strings.Contains(result.Problems[0], `\\files\iis`) || strings.Contains(result.Problems[0], "secret") {
		t.Errorf("shared settings: %+v %q", got, result.Problems)
	}
	// A damaged file is named.
	result, got = readFTP(t, map[string]string{"applicationHost.config": iisConfig[:900]})
	if len(got) != 0 || len(result.NotRead) != 1 || result.NotRead[0].Path != shownFolder+`\applicationHost.config` {
		t.Errorf("damaged: %+v %+v", got, result.NotRead)
	}
}

// FuzzIISFTP checks that no settings file stops the scan.
func FuzzIISFTP(f *testing.F) {
	f.Add(iisConfig)
	f.Fuzz(func(t *testing.T, text string) {
		settings := iisSettings{}
		if xmltext.NewDecoder(strings.NewReader(text)).Decode(&settings) != nil {
			return
		}
		for _, binding := range ftpBindings(settings, "file") {
			if len(binding.Thumbprint) != 2*sha1HashSize || binding.Port < 1 || binding.Port > 65535 {
				t.Errorf("got %+v", binding)
			}
		}
	})
}
