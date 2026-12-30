package truststore

// macOS's own list of trusted certificate authorities, which Safari and most apps use.
//
// It is a folder of certificates (Anchors), one per file, each named by its SHA-256
// fingerprint. The folder also holds certificates that are not trusted for everything:
// those for one use (European "qualified" certificates), Apple's own for its devices, and
// Apple's test ones. Anchors.plist beside it says which is which. On macOS 26.7 its
// "system" entries were the 158 that `security find-certificate` lists in
// SystemRootCertificates.keychain (December 2026).
//
// What an administrator or user trusts besides is in the keychains, which are not read.

import (
	"crypto/x509"
	"errors"
	"io/fs"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/scan/host/bplist"
	"github.com/dernspur/dernspur/internal/scan/host/certread"
	"github.com/dernspur/dernspur/internal/scan/host/regularfile"
)

const (
	// MacOSAnchors is the folder of macOS's certificates.
	MacOSAnchors = "/System/Library/Security/Certificates.bundle/Contents/Resources/Anchors"

	macOSAnchorList = MacOSAnchors + ".plist"
	macOSNote       = "this is macOS's own list, which Safari and most apps use"

	// macOSTrusted is the type of the certificates that programs trust.
	macOSTrusted = "system"
)

// anchorName is a fingerprint as the list writes it. Anything else is not used as the
// name of a file.
var anchorName = regexp.MustCompile(`^[0-9A-F]{64}$`)

// readMacOS adds macOS's own list. Another system has none, and nothing is added.
func (r *Result) readMacOS(root string) {
	data, err := regularfile.Read(filepath.Join(root, macOSAnchorList))
	if errors.Is(err, fs.ErrNotExist) {
		// Only the real machine must have it, not a folder of sample files.
		if runtime.GOOS == "darwin" && (root == "" || root == "/") {
			r.noMacOSList("the file " + macOSAnchorList + " is missing")
		}
		return
	}
	var names []string
	if err == nil {
		names, err = trustedAnchors(data)
	}
	if err != nil {
		r.noMacOSList(err.Error())
		return
	}
	certificates, unread := []*x509.Certificate{}, 0
	for _, name := range names {
		file, err := regularfile.Read(filepath.Join(root, MacOSAnchors, name+".cer"))
		if err != nil {
			unread++
			continue
		}
		certificate, err := certread.ParseOne(file)
		if err != nil {
			unread++
			continue
		}
		certificates = append(certificates, certificate)
	}
	if unread > 0 {
		r.Problems = append(r.Problems, "Dernspur could not read "+pluralCertificates(unread)+" in "+MacOSAnchors)
	}
	r.addStore(Store{Kind: KindSystem, Path: MacOSAnchors, Note: macOSNote, Certificates: unique(certificates)})
}

// noMacOSList says that the list is missing from the report, and why.
func (r *Result) noMacOSList(why string) {
	r.Problems = append(r.Problems, "Dernspur could not read macOS's own list of trusted root certificates ("+why+"). The list is therefore missing from this report.")
}

// trustedAnchors gives the fingerprints of the certificates that programs trust, in
// order. The list is a dictionary: under each key identifier, the certificates with it.
func trustedAnchors(data []byte) ([]string, error) {
	decoded, err := bplist.Decode(data)
	if err != nil {
		return nil, err
	}
	keys, ok := decoded.(map[string]any)
	if !ok {
		return nil, errors.New("it is not in the form that Dernspur knows")
	}
	names := []string{}
	for _, entries := range keys {
		list, _ := entries.([]any)
		for _, entry := range list {
			facts, _ := entry.(map[string]any)
			kind, _ := facts["type"].(string)
			name, _ := facts["sha2"].(string)
			if name = strings.ToUpper(name); kind == macOSTrusted && anchorName.MatchString(name) {
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return nil, errors.New("it is not in the form that Dernspur knows")
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}
