// Package encryptionkeys finds the private keys that people and services open encrypted files and
// messages with: those of GnuPG, age and SOPS, and the certificates of Windows' users. It also finds
// the keys that programs encrypt backups with (backup.go), those of hiera-eyaml for Puppet (eyaml.go), the one of a Windows domain that
// opens what Windows has saved for its users (dpapi.go), the one that FreeBSD encrypts crash
// dumps with (dumpon.go), and those that recover the disks of Macs (filevault.go). What was encrypted for a classical key
// can be copied today, and opened later with a quantum computer.
//
// The disk search finds the files: GnuPG's by the folder it keeps them in, and age's by the names
// they usually have, as age has no folder of its own. Bacula and Bareos name theirs in their settings. Windows' are in a folder too. They are judged from the report, by
// subject/encryptionkeys.
//
// The secret part of a key is never kept, and names and email addresses are not read. Files are
// read one byte at a time, which lets the reading stop before the secret (GnuPG) or drop each
// byte of it (age). So are settings files, which can have passwords in them (bacula.go).
package encryptionkeys

import (
	"errors"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/containerpaths"
	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/certfiles"
	"github.com/hordwise/hordwise/internal/scan/host/problem"
	"github.com/hordwise/hordwise/internal/scan/host/regularfile"
	"github.com/hordwise/hordwise/internal/util/crash"
)

// Collector finds and reads the keys. It holds nothing.
type Collector struct{}

var (
	_ collecting.Collecting = Collector{}
	_ collecting.Searcher   = Collector{}
)

// The topics that the disk search notes files under.
const (
	gnupgTopic   collecting.Topic = "encryption-keys-gnupg"
	ageTopic     collecting.Topic = "encryption-keys-age"
	windowsTopic collecting.Topic = "encryption-keys-windows"
	baculaTopic  collecting.Topic = "encryption-keys-bacula" // settings
	backupTopic  collecting.Topic = "encryption-keys-backup"
	eyamlTopic   collecting.Topic = "encryption-keys-eyaml" // settings
	dpapiTopic   collecting.Topic = "encryption-keys-dpapi"
)

// maxKeyFile is far more than a key file needs: the largest GnuPG key is about 10 KB.
const maxKeyFile = 1 << 16

// Search notes the files to read once the walk is over, as a GnuPG key can be in two files.
func (Collector) Search(_ *machinereport.Report, _ string, found collecting.Found) collecting.Search {
	return search{found}
}

type search struct{ found collecting.Found }

// ByName never picks a file out, as others may look at it too.
func (search) ByName(string, string, fs.DirEntry) collecting.Outcome { return collecting.Continue }

// Inspect notes a file that is a key by its name. Those in containers, and in folders of tests,
// examples and other people's code, are left out, as they are from the other key files
// (certfiles).
func (s search) Inspect(path, _ string, entry fs.DirEntry) {
	if !entry.Type().IsRegular() {
		return
	}
	topic := ageTopic
	switch {
	case isGnuPGKey(path):
		topic = gnupgTopic
	case isWindowsCertificate(path):
		topic = windowsTopic
	case isBaculaSettings(path):
		topic = baculaTopic
	case isEyamlSettings(path):
		topic = eyamlTopic
	case isBackupKey(path):
		topic = backupTopic
	case isDomainKey(path), isMasterKey(path):
		topic = dpapiTopic
	case !mayBeAgeKeys(path):
		return
	}
	if containerpaths.Top(path) == "" && certfiles.LeftOutByFolder(path) == "" {
		s.found.Note(topic, path)
	}
}

// Finish has nothing to do.
func (search) Finish() {}

// Collect reads the files that the disk search noted. A fault in one is that file's (or for
// GnuPG, that folder's) alone.
func (Collector) Collect(report *machinereport.Report, root string, work *collecting.Workspace) {
	guarded := func(what string, read func()) {
		if err := crash.Catch(read); err != nil {
			report.Problems = append(report.Problems, problem.CouldNot("read "+what, err))
		}
	}
	folders := map[string][]string{}
	for _, file := range work.Notes(gnupgTopic) {
		folders[filepath.Dir(file)] = append(folders[filepath.Dir(file)], file)
	}
	names := []string{}
	for folder := range folders {
		names = append(names, folder)
	}
	slices.Sort(names)
	for _, folder := range names {
		guarded(folder, func() {
			report.EncryptionKeys = append(report.EncryptionKeys, readGnuPG(root, folder, folders[folder])...)
		})
	}
	files := slices.Sorted(slices.Values(work.Notes(ageTopic)))
	for _, file := range files {
		guarded(file, func() {
			report.EncryptionKeys = append(report.EncryptionKeys, readAge(root, file)...)
		})
	}
	for _, file := range slices.Sorted(slices.Values(work.Notes(windowsTopic))) {
		guarded(file, func() {
			keys, err := readWindowsCertificate(root, file)
			if err != nil {
				report.Problems = append(report.Problems, problem.CouldNot("read the certificate "+file, err))
			}
			report.EncryptionKeys = append(report.EncryptionKeys, keys...)
		})
	}
	found := &programKeys{root: root, work: work, listed: map[string]bool{}}
	for _, file := range slices.Sorted(slices.Values(work.Notes(baculaTopic))) {
		guarded(file, func() {
			if err := found.readSettings(file); err != nil {
				report.Problems = append(report.Problems, problem.CouldNot("read the backup settings in "+file, err))
			}
		})
	}
	for _, file := range slices.Sorted(slices.Values(work.Notes(eyamlTopic))) {
		guarded(file, func() {
			if err := found.readEyamlSettings(file); err != nil {
				report.Problems = append(report.Problems, problem.CouldNot("read the settings in "+file, err))
			}
		})
	}
	guarded("the keys of backups and of hiera-eyaml", func() { found.readNamed(slices.Sorted(slices.Values(work.Notes(backupTopic)))) })
	report.EncryptionKeys = append(report.EncryptionKeys, found.keys...)
	if report.Machine.OS == "darwin" {
		guarded("FileVault's recovery keys", func() {
			report.EncryptionKeys = append(report.EncryptionKeys, readFileVault(root)...)
		})
	}
	if report.Machine.OS == "freebsd" {
		guarded("the settings of crash dumps", func() {
			key, err := readCrashDumps(root)
			if err != nil {
				report.Problems = append(report.Problems, problem.CouldNot("read the settings of crash dumps", err))
			}
			if key != nil {
				report.EncryptionKeys = append(report.EncryptionKeys, *key)
			}
		})
	}
	guarded("the keys that Windows saves secrets with", func() {
		keys, faults := readDPAPI(root, work.Notes(dpapiTopic))
		report.EncryptionKeys = append(report.EncryptionKeys, keys...)
		for _, file := range slices.Sorted(maps.Keys(faults)) {
			report.Problems = append(report.Problems, problem.CouldNot("read the domain's key in "+file, faults[file]))
		}
	})
}

// keyIn starts the entry of a key in a file.
func keyIn(file, program string) encryptionkeyreport.Key {
	return encryptionkeyreport.Key{File: file, Owner: certfiles.FileOwner(file), Program: program}
}

// inRoot gives where a file is found: under root in a scan of a copy of the file system.
func inRoot(root, file string) string {
	if root == "" || root == "/" {
		return file
	}
	return filepath.Join(root, file)
}

// openSlowly opens a key file for reading one byte at a time, so that no more of it is read into
// memory than is asked for. The caller closes the file.
func openSlowly(path string) (io.ByteReader, io.Closer, error) {
	file, err := regularfile.Open(path)
	if err != nil {
		return nil, nil, err
	}
	return &oneByte{file: io.LimitReader(file, maxKeyFile)}, file, nil
}

// oneByte reads a file one byte at a time.
type oneByte struct {
	file io.Reader
	byte [1]byte
}

func (r *oneByte) ReadByte() (byte, error) {
	_, err := io.ReadFull(r.file, r.byte[:])
	return r.byte[0], err
}

// whyNotOpened says in a few words why a key file could not be opened.
func whyNotOpened(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return "only its owner or " + problem.Administrator() + " may read it"
	}
	return "it could not be opened"
}

// hasName says whether a path's last parts are these, in any case.
func hasName(path string, parts ...string) bool {
	path = "/" + strings.ToLower(filepath.ToSlash(path))
	return strings.HasSuffix(path, "/"+strings.ToLower(strings.Join(parts, "/")))
}
