package encryptionkeys

// The keys that backup programs encrypt backups with. What is in a backup can be copied now, and
// opened later with a quantum computer:
//
//   - Bacula and Bareos name them in the client's settings (bacula.go): the machine's own key pair,
//     and the public half of any master keys.
//   - Proxmox Backup encrypts with AES. Its master key (RSA 4096) is optional, and encrypts a copy
//     of that AES key into each backup. Proxmox VE has its public half in
//     /etc/pve/priv/storage/NAME.master.pem, and the client in
//     ~/.config/proxmox-backup/master-public.pem. "key create-master-key" writes master-public.pem
//     and master-private.pem. Tried with version 3.4.
//   - Amanda's script amcrypt-ossl-asym has backup-pubkey.pem and backup-privkey.pem in the home
//     folder of its user.
//
// A public half is listed even if the private one is not on this machine, as it shows that the
// backups can be opened with that key. All of them are RSA, as the programs accept nothing else.
//
// The secret part is not read, or passed over (packages keyfiles and certificates).

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/scan/host/certificates"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/certfiles"
	"github.com/hordwise/hordwise/internal/scan/host/keyfiles"
)

// keyPair is the names of the two halves of a key that a program keeps in one folder.
type keyPair struct{ program, use, private, public string }

var keyPairs = []keyPair{
	{encryptionkeyreport.ProgramProxmox, encryptionkeyreport.UseBackupMaster, "master-private.pem", "master-public.pem"},
	{encryptionkeyreport.ProgramAmanda, encryptionkeyreport.UseBackups, "backup-privkey.pem", "backup-pubkey.pem"},
}

// isBackupKey says whether a file is a backup program's key, by its name.
func isBackupKey(path string) bool {
	return isProxmoxStorageKey(path) || slices.ContainsFunc(keyPairs, func(p keyPair) bool {
		return hasName(path, p.private) || hasName(path, p.public)
	})
}

// isProxmoxStorageKey says whether a file is the master key of one of Proxmox VE's storages.
func isProxmoxStorageKey(path string) bool {
	path = filepath.ToSlash(path)
	folder, name := path[:strings.LastIndexByte(path, '/')+1], path[strings.LastIndexByte(path, '/')+1:]
	return strings.HasSuffix(folder, "/priv/storage/") && strings.HasSuffix(name, ".master.pem")
}

// backups lists the keys of backup programs, each file once. It notes what it lists for
// certfiles, which would otherwise take them for proof of identity.
type backups struct {
	root   string
	work   *collecting.Workspace
	listed map[string]bool
	keys   []encryptionkeyreport.Key
}

// readSettings lists the keys that a Bacula or Bareos client encrypts with.
func (b *backups) readSettings(file string) error {
	var failed error // in a file that the settings name
	open := func(path string) (io.ByteReader, io.Closer, error) {
		data, closer, err := openSlowly(inRoot(b.root, path))
		failed = errors.Join(failed, err)
		return data, closer, err
	}
	data, closer, err := open(file)
	if err != nil {
		return err
	}
	defer closer.Close()
	program := encryptionkeyreport.ProgramBacula
	if strings.Contains(strings.ToLower(filepath.ToSlash(file)), "bareos-fd") {
		program = encryptionkeyreport.ProgramBareos
	}
	for _, client := range parseBacula(data, open) {
		if !client.encrypts {
			continue // the keys only sign
		}
		if client.keypair != "" {
			b.add(client.keypair, program, encryptionkeyreport.UseBackups)
		}
		for _, master := range client.masters {
			b.add(master, program, encryptionkeyreport.UseBackupMaster)
		}
	}
	return failed
}

// readNamed lists the keys that are known by the names of their files. files are all of them.
func (b *backups) readNamed(files []string) {
	for _, file := range files {
		if isProxmoxStorageKey(file) {
			b.add(file, encryptionkeyreport.ProgramProxmox, encryptionkeyreport.UseBackupMaster)
			continue
		}
		for _, pair := range keyPairs {
			folder := file[:len(file)-len(filepath.Base(file))]
			private := folder + pair.private
			switch {
			case hasName(file, pair.private):
				b.addPair(file, folder+pair.public, pair)
			case hasName(file, pair.public) && !slices.Contains(files, private):
				b.add(file, pair.program, pair.use)
			}
		}
	}
}

// addPair lists a private key whose public half may be beside it. A password hides even the kind
// of the private one, and the public one then tells.
func (b *backups) addPair(private, public string, pair keyPair) {
	before := len(b.keys)
	b.add(private, pair.program, pair.use)
	if len(b.keys) == before || b.keys[before].Algorithm != "" {
		return
	}
	if described, err := describeBackupKey(inRoot(b.root, public)); err == nil {
		b.keys[before].NotRead = ""
		setPublicKey(&b.keys[before], described.public)
		b.keys[before].Use = pair.use
	}
}

// add lists the key in a file, unless it is listed already or the file has no key.
func (b *backups) add(file, program, use string) {
	if b.listed[file] {
		return
	}
	key := keyIn(file, program)
	if !isFullPath(file) {
		key.NotRead = "the settings do not give its full path"
	} else {
		described, err := describeBackupKey(inRoot(b.root, file))
		switch {
		case errors.Is(err, errNoKey):
			return
		case errors.Is(err, os.ErrNotExist):
			key.NotRead = "the file that the settings name does not exist"
		case err != nil:
			key.NotRead = whyNotOpened(err)
		case described.public.Algorithm == "":
			key.NotRead = "a password protects it, which hides what kind of key it is"
		default:
			setPublicKey(&key, described.public)
		}
		key.PublicOnly = described.publicOnly
		if described.identity != "" {
			b.work.Note(certfiles.BackupKeyTopic, described.identity)
		}
	}
	if key.Algorithm != "" {
		key.Use = use
	}
	b.listed[file] = true
	b.work.Note(certfiles.ListedKeyTopic, file)
	b.keys = append(b.keys, key)
}

// backupKey is what a key's file says of it.
type backupKey struct {
	public     certinfo.PublicKeyReport
	publicOnly bool   // the private half is not in the file
	identity   string // see certfiles.PublicKeyIdentity; "" if not known
}

// errNoKey means that the file holds no key.
var errNoKey = errors.New("no key in the file")

// describeBackupKey reads a certificate, with or without its private key, a public key, or a
// private key's public part.
func describeBackupKey(path string) (backupKey, error) {
	file, err := certificates.ReadDiskFile(path)
	if err == nil && len(file.Certificates) > 0 {
		first := file.Certificates[0]
		return backupKey{certinfo.DescribePublicKey(first), file.PrivateKeys == 0, certfiles.PublicKeyIdentity(first)}, nil
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) {
		return backupKey{}, err
	}
	private, err := keyfiles.Read(path)
	if err == nil {
		return backupKey{public: certinfo.PublicKeyReport{Algorithm: private.Algorithm, Bits: scalar.Bits(private.Bits), Curve: private.Curve}}, nil
	}
	if !errors.Is(err, keyfiles.ErrNotKey) {
		return backupKey{}, err
	}
	_, public, err := readPublicKey(path)
	if err != nil {
		return backupKey{}, err
	}
	return backupKey{public, true, ""}, nil
}

// readPublicKey reads a file that has an RSA public key and nothing else, and gives the name of its
// PEM block. errNoKey means that it has something else: the programs here refuse any other kind.
func readPublicKey(path string) (string, certinfo.PublicKeyReport, error) {
	data, closer, err := openSlowly(path)
	if err != nil {
		return "", certinfo.PublicKeyReport{}, err
	}
	defer closer.Close()
	block := publicBlock(data)
	if block == nil {
		return "", certinfo.PublicKeyReport{}, errNoKey
	}
	var key any
	if block.Type == "PUBLIC KEY" {
		key, err = x509.ParsePKIXPublicKey(block.Bytes)
	} else {
		key, err = x509.ParsePKCS1PublicKey(block.Bytes)
	}
	public, isRSA := key.(*rsa.PublicKey)
	if err != nil || !isRSA {
		return "", certinfo.PublicKeyReport{}, errNoKey
	}
	return block.Type, certinfo.DescribePublicKey(&x509.Certificate{PublicKey: public}), nil
}

// maxPEMLine is more than a line of PEM text has.
const maxPEMLine = 200

// publicBlock reads the public key that a PEM file starts with, or gives nil. It stops at the
// first line of anything else, before what could be a secret.
func publicBlock(data io.ByteReader) *pem.Block {
	text := ""
	for len(text) < maxKeyFile {
		line := ""
		for !strings.HasSuffix(line, "\n") && len(line) < maxPEMLine {
			c, err := data.ReadByte()
			if err != nil {
				break
			}
			line += string([]byte{c})
		}
		switch start := strings.TrimSpace(line); {
		case line == "":
			return nil
		case text == "" && start != "-----BEGIN PUBLIC KEY-----" && start != "-----BEGIN RSA PUBLIC KEY-----":
			return nil
		case strings.HasPrefix(start, "-----END "):
			block, _ := pem.Decode([]byte(text + start + "\n"))
			return block
		}
		text += line
	}
	return nil
}
