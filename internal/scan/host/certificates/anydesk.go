package certificates

// The certificate that AnyDesk, a remote desktop program, makes for itself when it first starts. It
// presents it to those who connect straight to the computer. AnyDesk keeps the certificate and its private
// key in its settings file, service.conf, each as PEM text on one line with "\n" for the line ends:
//
//	ad.anynet.cert=-----BEGIN CERTIFICATE-----\nMIIC...
//	ad.anynet.pkey=-----BEGIN PRIVATE KEY-----\nMIIE...
//
// Only the certificate is decoded. The line of the key is only looked at to see that it is a key.
//
// The folders are those that AnyDesk documents for an installed program. Makers of customised
// versions ("custom clients") have a folder of their own each. A copy that somebody runs without installing it keeps
// its settings in that user's home folder, and is not looked for.

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/hordwise/hordwise/internal/scan/host/certread"
	"github.com/hordwise/hordwise/internal/scan/host/problem"
	"github.com/hordwise/hordwise/internal/scan/host/rootfs"
)

const (
	anyDeskSettings    = "service.conf"
	anyDeskCertSetting = "ad.anynet.cert"
	anyDeskKeySetting  = "ad.anynet.pkey"
)

// anyDeskPrograms are the names of its program, without ".exe": on Linux, and on Windows and macOS.
var anyDeskPrograms = []string{"anydesk", "AnyDesk"}

// anyDeskFolders are its folders on Linux and macOS, as patterns.
var anyDeskFolders = []string{"/etc/anydesk", "/etc/anydesk_ad_*"}

// anyDeskWindowsFolders are its folders on Windows, in the folder of programs' data.
func anyDeskWindowsFolders(programData string) []string {
	return []string{filepath.Join(programData, "AnyDesk"), filepath.Join(programData, "AnyDesk", "ad_*")}
}

// addAnyDesk adds the certificate in each AnyDesk settings file in the folders, which are patterns.
func (r *Result) addAnyDesk(root string, folders []string) {
	for _, folder := range folders {
		// A folder that cannot be listed has no match. Without a pattern the file is tried all the same,
		// so that a refusal is reported.
		files := []string{filepath.ToSlash(filepath.Join(folder, anyDeskSettings))}
		if strings.Contains(folder, "*") {
			files = rootfs.Glob(root, files[0])
		}
		for _, file := range files {
			r.addAnyDeskFile(root, file)
		}
	}
}

// addAnyDeskFile adds the certificate in one settings file.
func (r *Result) addAnyDeskFile(root, file string) {
	shown := file
	if rootfs.OwnMachine(root) {
		shown = filepath.FromSlash(file) // as Windows writes it there
	}
	data, err := rootfs.ReadFile(root, file, maxFile)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.NotRead = append(r.NotRead, problem.File(shown, err))
		}
		return
	}
	certificate, hasKey := anyDeskValues(string(data))
	if certificate == "" {
		return // AnyDesk has not started yet
	}
	found, _ := certread.ParseCertificates([]byte(certificate))
	if len(found) == 0 {
		r.addProblem("Hordwise could not read AnyDesk's certificate in " + shown)
		return
	}
	own := Own{Store: shown, Owner: "machine", Certificate: found[0], Thumbprint: certread.SHA1Thumbprint(found[0]), Key: KeyNotNamed,
		Services: []ServiceUse{{Service: "AnyDesk", Config: shown, Certificate: shown, Programs: anyDeskPrograms}}}
	if hasKey {
		own.Key, own.Provider = KeyFile, shown
	}
	r.Certificates = append(r.Certificates, own)
}

// anyDeskValues gives the certificate in the text of a settings file, as ordinary PEM, and says
// whether the file has a private key.
func anyDeskValues(text string) (certificate string, hasKey bool) {
	for line := range strings.Lines(text) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch strings.TrimSpace(name) {
		case anyDeskCertSetting:
			certificate = strings.ReplaceAll(value, `\n`, "\n")
		case anyDeskKeySetting:
			hasKey = strings.Contains(value, "PRIVATE KEY-----")
		}
	}
	return certificate, hasKey
}
