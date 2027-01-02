package kerberosconf

// macOS's own Kerberos is Heimdal (1.5.1apple1), which has other names for the settings of
// [libdefaults], and reads them in another way. Tried 2027-01-01 with macOS 26.7, by looking at
// what kinit asks a server for:
//
//   - default_etypes counts, and default_as_etypes in its place for a login. By its manual,
//     default_tgs_etypes is the same for a service (not tried);
//   - MIT's permitted_enctypes and default_tkt_enctypes do nothing;
//   - a setting that is there again adds to the first, in the other file as well;
//   - quotation marks are not taken off a value, which then names no type.

import (
	"slices"

	"github.com/hordwise/hordwise/internal/data/report/kerberosreport"
)

// macFiles are the files that macOS's Kerberos reads.
var macFiles = []string{"/Library/Preferences/edu.mit.Kerberos", "/etc/krb5.conf"}

// macMITFile is that of MIT Kerberos from Homebrew on an Intel Mac.
const macMITFile = "/usr/local/etc/krb5.conf"

// ReadMac is Read for a Mac.
func ReadMac(root string) []Value {
	files := rooted(root)
	found := []Value{}
	for _, file := range macFiles {
		lines := linesOf(files, file)
		for _, name := range kerberosreport.HeimdalSettings {
			text := ""
			for _, l := range lines {
				if l.name == name && slices.Equal(l.in, []string{"libdefaults"}) {
					text += l.value + " "
				}
			}
			if text != "" {
				found = append(found, Value{Name: name, File: file, Text: text})
			}
		}
	}
	return append(found, clientSettings(files, macMITFile)...)
}
