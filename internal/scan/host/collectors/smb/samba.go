package smb

// This file reads which versions and ciphers Samba's file server allows, from smb.conf, and what
// Samba does without a setting, from its own library files. Nothing is run.
//
// Learnt from Samba 4.16.11 (FreeBSD 15.1), 4.23.6 (Ubuntu 26.04) and 4.23.13 (openSUSE Leap 16.1),
// by asking testparm and by scanning the server:
//
//   - Case and spaces do not matter in the name of a setting. The last one in the file wins, and
//     only the [global] section counts.
//   - "SMB2" means 2.1 and "SMB3" means 3.1.1, as a lowest version too.
//   - A list that starts with "+" or "-" changes the default list. A name that Samba does not know
//     is ignored. An empty list is as if it was not there, but with one that has no known name the
//     server lets nobody in.
//   - SMB 3.0 is refused if the lists leave out its one cipher, AES-128-CCM, or the one algorithm
//     that signs it, AES-CMAC. Switching encryption off does not matter to it. SMB 2 is refused if
//     they leave out HMAC-SHA-256, which signs it.
//   - Samba does not start with a wrong value for a version or for encryption. The report then has
//     what it does without the setting.
//   - Signing with AES-GMAC was taken out of Samba for a fault in it (CVE-2026-126983), in
//     security updates too. The default list in the library shows which kind this is, and a Samba
//     without it ignores the setting.
//   - SMB 1 can be left out when Samba is built, as openSUSE does. The setting then does nothing.

import (
	"bytes"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/scan/host/rootfs"
	"github.com/hordwise/hordwise/internal/scan/host/serviceconf"
)

// smb1 stands for SMB 1, whose versions have names and no numbers.
const smb1 = 0x0100

// sambaVersions are the names of the versions, in small letters. Those before NT1 are older still,
// and have no cryptography of their own to report.
var sambaVersions = map[string]uint64{
	"core": 1, "coreplus": 2, "lanman1": 3, "lanman2": 4, "nt1": smb1,
	"smb2_02": smb202, "smb2_10": smb210, "smb2": smb210,
	"smb3_00": smb300, "smb3_02": smb302, "smb3_11": smb311, "smb3": smb311,
}

// The names of the algorithms in lists, in small letters.
var (
	sambaCiphers = map[string]settingreport.Algorithm{
		"aes-128-gcm": smbreport.AES128GCM, "aes-128-ccm": smbreport.AES128CCM,
		"aes-256-gcm": smbreport.AES256GCM, "aes-256-ccm": smbreport.AES256CCM,
	}
	sambaSigning = map[string]string{"aes-128-gmac": "AES-GMAC", "aes-128-cmac": "AES-CMAC", "hmac-sha256": "HMAC-SHA-256"}
)

// sambaPrograms are where the file server is, if it is installed.
var sambaPrograms = []string{"/usr/sbin/smbd", "/usr/local/sbin/smbd", "/usr/local/samba/sbin/smbd"}

// Where the two library files are that say how Samba was built.
var (
	settingsLibrary = []string{"/usr/lib/*/libsamba-hostconfig.so*", "/usr/lib64/libsamba-hostconfig.so*", "/usr/lib/libsamba-hostconfig.so*",
		"/usr/local/lib/samba4/libsamba-hostconfig.so*", "/usr/local/samba/lib/libsamba-hostconfig.so*"}
	serverLibrary = []string{"/usr/lib/*/samba/libsmbd-base*", "/usr/lib64/samba/libsmbd-base*", "/usr/lib/samba/libsmbd-base*",
		"/usr/local/lib/samba4/private/libsmbd-base*", "/usr/local/samba/lib/private/libsmbd-base*"}
)

// maxLibrary is the largest library file read. They are about 2 MB.
const maxLibrary = 32 << 20

// build is what a Samba does without a setting, and what it cannot do at all.
type build struct {
	lowest  uint64 // the lowest version
	ciphers []string
	signing []string
	// fixed is true before Samba 4.15, which had no settings for the two lists.
	fixed bool
	// noSMB1 is true if SMB 1 was left out.
	noSMB1 bool
}

var (
	// The name that each of Samba's libraries gives its version: "SAMBA_4.23.6_UBUNTU...".
	versionInLibrary = regexp.MustCompile(`\x00SAMBA_(\d+)\.(\d+)`)
	signingInLibrary = []byte("server smb3 signing algorithms")
	gmacInLibrary    = []byte("AES-128-GMAC")
	smb1InLibrary    = []byte("NT LM 0.12") // the name that SMB 1 has on the network
)

// readBuild looks at the library files. What cannot be read is taken for a recent Samba.
func readBuild(root string) build {
	b := build{lowest: smb202, ciphers: []string{"aes-128-gcm", "aes-128-ccm", "aes-256-gcm", "aes-256-ccm"}, signing: []string{"aes-128-cmac", "hmac-sha256"}}
	library := firstFile(root, settingsLibrary)
	if library == nil {
		return b
	}
	version := 0 // 4.16 is 416
	if found := versionInLibrary.FindSubmatch(library); found != nil {
		major, _ := strconv.Atoi(string(found[1]))
		minor, _ := strconv.Atoi(string(found[2]))
		version = major*100 + minor
	}
	if version > 0 && version < 411 { // SMB 1 was on until then
		b.lowest = sambaVersions["lanman1"]
	}
	switch {
	case !bytes.Contains(library, signingInLibrary):
		b.fixed, b.ciphers, b.signing = true, b.ciphers[:2], b.signing[:1]
	case bytes.Contains(library, gmacInLibrary):
		b.signing = append([]string{"aes-128-gmac"}, b.signing...)
	}
	if version >= 417 { // the first that can be built without it
		server := firstFile(root, serverLibrary)
		b.noSMB1 = server != nil && !bytes.Contains(server, smb1InLibrary)
	}
	return b
}

// firstFile is the first of these files that can be read, or nil.
func firstFile(root string, patterns []string) []byte {
	for _, pattern := range patterns {
		for _, path := range rootfs.Glob(root, pattern) {
			if data, err := rootfs.ReadFile(root, path, maxLibrary); err == nil {
				return data
			}
		}
	}
	return nil
}

// collectSamba puts Samba's file server in the report, if it is installed and has settings: it
// does not start without the file.
func collectSamba(report *machinereport.Report, root string) {
	if !slices.ContainsFunc(sambaPrograms, func(path string) bool {
		file, err := rootfs.Stat(root, path)
		return err == nil && !file.IsDir()
	}) {
		return
	}
	layout := serviceconf.Samba
	layout.Blocks, layout.Backslash = serviceconf.BlocksSections, true
	for _, config := range layout.Open(root) {
		layout := layout
		layout.Include = nil // leaves the include lines among the others
		settings := sambaSettings(config)
		side := readBuild(root).read(settings)
		side.Software, side.File = smbreport.Samba, config.Main
		if settings["configbackend"] == "registry" || includesRegistry(layout.File(root, config.Main)) {
			report.Notes = append(report.Notes, "Samba keeps some or all of its settings in its own registry, which Hordwise does not read. "+
				"The versions and ciphers of SMB in this report are those of "+config.Main+" alone.")
		}
		if len(side.Versions) > 0 {
			report.SMB = append(report.SMB, side)
		}
	}
}

// includesRegistry says whether the file has the line "include = registry", which names no file.
// config must be one that does not follow such lines.
func includesRegistry(config *serviceconf.Config) bool {
	return slices.ContainsFunc(config.InOrder(), func(line serviceconf.PlacedLine) bool {
		return line.Word == "include" && strings.EqualFold(strings.Join(line.Values, " "), "registry")
	})
}

// sambaNames are the other names of settings.
var sambaNames = map[string]string{
	"minprotocol": "serverminprotocol", "maxprotocol": "servermaxprotocol", "protocol": "servermaxprotocol", "smbencrypt": "serversmbencrypt",
}

// sambaSettings are the settings of [global], with names in small letters and without spaces. The
// last of each counts.
func sambaSettings(config *serviceconf.Config) map[string]string {
	settings := map[string]string{}
	for _, line := range config.InOrder() {
		if line.Block != nil && line.Block.Name != "global" && line.Block.Name != "globals" {
			continue
		}
		// The reader of lines takes two words for the name, and the rest of a longer one is with
		// the value: "server_min", "protocol = NT1".
		name, value := line.Word, strings.Join(line.Values, " ")
		if more, after, longer := strings.Cut(value, "="); longer {
			name, value = name+more, after
		}
		name = strings.NewReplacer(" ", "", "_", "", "\t", "").Replace(strings.ToLower(name))
		if usual, other := sambaNames[name]; other {
			name = usual
		}
		settings[name] = strings.ToLower(strings.TrimSpace(value))
	}
	return settings
}

// read works out what the settings allow.
func (b build) read(settings map[string]string) smbreport.Side {
	side := smbreport.Side{Server: true, Versions: []settingreport.Algorithm{}, Ciphers: []settingreport.Algorithm{}}
	version := func(setting string, otherwise uint64) uint64 {
		if v, known := sambaVersions[settings[setting]]; known {
			return v
		}
		return otherwise // not set, "default", or a name that Samba refuses
	}
	lowest, highest := version("serverminprotocol", b.lowest), version("servermaxprotocol", smb311)
	allowed := func(versions ...uint64) bool {
		return slices.ContainsFunc(versions, func(v uint64) bool { return v >= lowest && v <= highest })
	}
	add := func(name string, signing ...string) {
		side.Versions = append(side.Versions, settingreport.Algorithm{Name: name, Primitives: signing})
	}

	signing, ciphers := b.signing, b.ciphers
	if !b.fixed {
		signing = listed(settings["serversmb3signingalgorithms"], b.signing)
		ciphers = listed(settings["serversmb3encryptionalgorithms"], b.ciphers)
	}
	if len(signing) == 0 || len(ciphers) == 0 {
		return side // nobody can connect
	}
	// SMB 3.0 has no choice of algorithms, and both of its own must be listed.
	has30 := allowed(smb300, smb302) && slices.Contains(signing, "aes-128-cmac") && slices.Contains(ciphers, "aes-128-ccm")
	if allowed(smb311) {
		names := []string{}
		for _, name := range signing {
			names = append(names, sambaSigning[name])
		}
		add(smbreport.Version311, names...)
	}
	if has30 {
		add(smbreport.Version30, "AES-CMAC")
	}
	if allowed(smb202, smb210) && (b.fixed || slices.Contains(signing, "hmac-sha256")) {
		add(smbreport.Version2, "HMAC-SHA-256")
	}
	if allowed(smb1) && !b.noSMB1 {
		add(smbreport.Version1, "MD5")
	}

	switch settings["serversmbencrypt"] {
	case "off", "disabled", "no", "false", "0":
		return side
	case "required", "mandatory", "force", "forced":
		side.EncryptionRequired = true
	}
	for _, name := range ciphers {
		if allowed(smb311) || name == "aes-128-ccm" && has30 {
			c := sambaCiphers[name]
			side.Ciphers = append(side.Ciphers, settingreport.Algorithm{Name: c.Name, Primitives: slices.Clone(c.Primitives)})
		}
	}
	return side
}

// listed is what a list allows, in its order, of the names that this Samba knows: all of those are
// in its default list. An empty list means the default.
func listed(value string, known []string) []string {
	names := strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(" \t,;", r) })
	if len(names) == 0 {
		return known
	}
	found := []string{}
	if strings.ContainsAny(names[0][:1], "+-") {
		found = slices.Clone(known)
	}
	for _, name := range names {
		bare := strings.TrimLeft(name, "+-")
		switch {
		case !slices.Contains(known, bare):
		case strings.HasPrefix(name, "-"):
			found = slices.DeleteFunc(found, func(f string) bool { return f == bare })
		case !slices.Contains(found, bare):
			found = append(found, bare)
		}
	}
	return found
}
