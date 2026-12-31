package certificates

// Which certificate the FTP service of IIS uses. Unlike IIS's web sites, it
// does its own TLS and has nothing in HTTP.sys's registry settings (see
// windows_services.go): the certificate is named, by its SHA-1 thumbprint, in
// IIS's own settings file, applicationHost.config:
//
//	<system.applicationHost><sites>
//	    <site name="Files">
//	        <bindings>
//	            <binding protocol="ftp" bindingInformation="*:21:" />
//	        </bindings>
//	        <ftpServer><security>
//	            <ssl serverCertHash="69150C..." />
//	        </security></ftpServer>
//	    </site>
//	    <siteDefaults> what a site has that does not say otherwise </siteDefaults>
//	</sites></system.applicationHost>
//
// Several IIS servers can share one settings file, usually on another machine.
// redirection.config, in the same folder, then says where it is. That file is
// not fetched: the report says so.
//
// Only administrators can read the folder. Not read: a part of the settings
// kept in a file of its own (configSource).

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/scan/host/problem"
	"github.com/hordwise/hordwise/internal/scan/host/regularfile"
	"github.com/hordwise/hordwise/internal/util/xmltext"
)

const (
	iisFTP = "IIS FTP" // the service's name in the report

	// maxIISSettings is the largest settings file read. A server with
	// thousands of sites has a few megabytes.
	maxIISSettings = 16 << 20
)

// iisSettings is what is read of applicationHost.config.
type iisSettings struct {
	Sites    []iisSite `xml:"system.applicationHost>sites>site"`
	Defaults iisSSL    `xml:"system.applicationHost>sites>siteDefaults>ftpServer>security>ssl"`
}

type iisSite struct {
	Name     string `xml:"name,attr"`
	Bindings []struct {
		Protocol    string `xml:"protocol,attr"`
		Information string `xml:"bindingInformation,attr"` // "address:port:host name"
	} `xml:"bindings>binding"`
	SSL iisSSL `xml:"ftpServer>security>ssl"`
}

type iisSSL struct {
	// Hash is nil where it is not set, which means that the default counts;
	// "" sets no certificate.
	Hash *string `xml:"serverCertHash,attr"`
}

// iisRedirection is what is read of redirection.config.
type iisRedirection struct {
	Redirection struct {
		Enabled string `xml:"enabled,attr"`
		Path    string `xml:"path,attr"`
	} `xml:"configurationRedirection"`
}

// readIISFTP reads which certificates the FTP sites of IIS use. folder is
// IIS's settings folder, and shown is what the report calls it. What could not
// be read is added to the result. A machine without IIS has no such folder,
// and gives nothing.
func (r *Result) readIISFTP(folder, shown string) []WindowsBinding {
	redirection := iisRedirection{}
	r.readIISFile(folder, shown, "redirection.config", &redirection)
	if strings.EqualFold(redirection.Redirection.Enabled, "true") {
		r.addProblem("IIS keeps its settings in another folder (" + redirection.Redirection.Path +
			"), which Hordwise did not read. The certificates of its FTP sites may be missing from this report")
		return nil
	}
	settings := iisSettings{}
	if !r.readIISFile(folder, shown, "applicationHost.config", &settings) {
		return nil
	}
	return ftpBindings(settings, joinWindows(shown, "applicationHost.config"))
}

// readIISFile reads one of IIS's settings files into settings, and says
// whether it did.
func (r *Result) readIISFile(folder, shown, name string, settings any) bool {
	data, err := regularfile.ReadLimit(filepath.Join(folder, name), maxIISSettings)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err == nil {
		err = xmltext.NewDecoder(bytes.NewReader(data)).Decode(settings)
	}
	if err != nil {
		r.NotRead = append(r.NotRead, problem.File(joinWindows(shown, name), err))
	}
	return err == nil
}

// joinWindows joins a Windows folder and a file name on any system, as the
// tests run on Linux too.
func joinWindows(folder, name string) string { return folder + `\` + name }

// ftpBindings gives one binding for each port of each FTP site that has a
// certificate. file is the settings file, for the report.
func ftpBindings(settings iisSettings, file string) []WindowsBinding {
	bindings := []WindowsBinding{}
	for _, site := range settings.Sites {
		hash := site.SSL.Hash
		if hash == nil {
			hash = settings.Defaults.Hash
		}
		if hash == nil {
			continue
		}
		thumbprint := strings.ToUpper(strings.TrimSpace(*hash))
		if raw, err := hex.DecodeString(thumbprint); err != nil || len(raw) != sha1HashSize {
			continue // none, or not a hash
		}
		for _, binding := range site.Bindings {
			port := ftpPort(binding.Information)
			if !strings.EqualFold(binding.Protocol, "ftp") || port == 0 {
				continue
			}
			bindings = append(bindings, WindowsBinding{
				Service: iisFTP, Thumbprint: thumbprint, Port: port,
				// The port is part of it, as a site can have several.
				Where: file + " (site " + site.Name + ", port " + strconv.Itoa(port) + ")",
			})
		}
	}
	return bindings
}

// ftpPort takes the port from a binding's "address:port:host name", in which
// the address may be IPv6 ("[::1]:21:"). It gives 0 if there is none.
func ftpPort(information string) int {
	hostAt := strings.LastIndex(information, ":")
	if hostAt < 0 {
		return 0
	}
	port := portOf(information[:hostAt])
	if port < 1 || port > 65535 {
		return 0
	}
	return port
}
