package certificates

// The certificates that NoMachine, a remote desktop program, makes for itself when it is installed. One is
// for its own protocol (the program nxd), and one for its web pages (nxhtd). Each is an ordinary file in
// the program's folder with its private key beside it, and no setting names it: to use another
// certificate, NoMachine's documentation says to replace the file.

import (
	"path/filepath"

	"github.com/hordwise/hordwise/internal/scan/host/certread"
	"github.com/hordwise/hordwise/internal/scan/host/rootfs"
)

// noMachineFolders are the program's folders on Linux and macOS, as NoMachine documents them. On Windows it
// is the one below.
var noMachineFolders = []string{"/usr/NX", "/Applications/NoMachine.app/Contents/Frameworks"}

// noMachineWindowsFolders is its folder on Windows, in the folder of programs.
func noMachineWindowsFolders(programFiles string) []string {
	return []string{filepath.Join(programFiles, "NoMachine")}
}

// noMachineCertificates are the files, and what uses each.
var noMachineCertificates = []struct {
	key, service string
	programs     []string
}{
	{"nx_host_rsa_key", "NoMachine", []string{"nxd"}},
	{"ht_host_rsa_key", "NoMachine's web pages", []string{"nxhtd", "nxhtd.bin"}},
}

// addNoMachine adds the certificates in NoMachine's folders, where it is installed.
func (r *Result) addNoMachine(root string, folders []string) {
	uses := []ServiceUse{}
	for _, folder := range folders {
		for _, kind := range noMachineCertificates {
			key := filepath.Join(folder, "etc", "keys", "host", kind.key)
			if !rootfs.OwnMachine(root) {
				key = filepath.ToSlash(key)
			}
			if _, err := rootfs.Stat(root, key+".crt"); err != nil {
				continue // it is not installed, or has no web pages, as the free client has not
			}
			uses = append(uses, ServiceUse{Service: kind.service, Config: key + ".crt", Certificate: key + ".crt", Key: key, Programs: kind.programs})
		}
	}
	r.addServices(root, uses, r.positions())
}

// positions gives the place of each certificate in the list, by its fingerprint.
func (r *Result) positions() map[string]int {
	position := map[string]int{}
	for i, own := range r.Certificates {
		position[certread.Fingerprint(own.Certificate)] = i
	}
	return position
}
