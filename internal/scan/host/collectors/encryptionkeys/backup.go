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
	"path"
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
	eyamlPair,
}

// isBackupKey says whether a file is a backup program's key, or hiera-eyaml's, by its name.
func isBackupKey(path string) bool {
	return isProxmoxStorageKey(path) || slices.ContainsFunc(keyPairs, func(pair keyPair) bool {
		return hasName(path, pair.private) || hasName(path, pair.public)
	})
}

// isProxmoxStorageKey says whether a file is the master key of one of Proxmox VE's storages.
func isProxmoxStorageKey(path string) bool {
	path = filepath.ToSlash(path)
	folder, name := path[:strings.LastIndexByte(path, '/')+1], path[strings.LastIndexByte(path, '/')+1:]
	return strings.HasSuffix(folder, "/priv/storage/") && strings.HasSuffix(name, ".master.pem")
}

// programKeys lists the keys of backup programs and of hiera-eyaml (eyaml.go), each file once. It notes what it lists for
// certfiles, which would otherwise take them for proof of identity.
type programKeys struct {
	root   string
	work   *collecting.Workspace
	listed map[string]bool
	keys   []encryptionkeyreport.Key
}

// readSettings lists the keys that a Bacula or Bareos client encrypts with.
func (p *programKeys) readSettings(file string) error {
	var failed error // in a file that the settings name
	open := func(path string) (io.ByteReader, io.Closer, error) {
		data, closer, err := openSlowly(inRoot(p.root, path))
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
			p.add(client.keypair, program, encryptionkeyreport.UseBackups)
		}
		for _, master := range client.masters {
			p.add(master, program, encryptionkeyreport.UseBackupMaster)
		}
	}
	return failed
}

// readNamed lists the keys that are known by the names of their files. files are all of them.
func (p *programKeys) readNamed(files []string) {
	for _, file := range files {
		if isProxmoxStorageKey(file) {
			p.add(file, encryptionkeyreport.ProgramProxmox, encryptionkeyreport.UseBackupMaster)
			continue
		}
		for _, pair := range keyPairs {
			folder := file[:len(file)-len(filepath.Base(file))]
			private := folder + pair.private
			switch {
			case hasName(file, pair.private):
				p.addPair(file, folder+pair.public, pair)
			case hasName(file, pair.public) && !slices.Contains(files, private):
				p.add(file, pair.program, pair.use)
			}
		}
	}
}

// addPair lists a private key whose public half may be in another file. If the private one cannot
// be read, or a password hides even its kind, the public one tells.
//
// The private one can be listed already, if the program's settings name it and not the public one.
func (p *programKeys) addPair(private, public string, pair keyPair) {
	private, public = p.asFound(private), p.asFound(public)
	p.add(private, pair.program, pair.use)
	at := slices.IndexFunc(p.keys, func(key encryptionkeyreport.Key) bool { return key.File == private })
	if at < 0 {
		return
	}
	described, err := describeBackupKey(inRoot(p.root, public))
	if err != nil {
		return
	}
	p.noteListed(public, pair.program, described)
	if p.keys[at].Algorithm == "" {
		p.keys[at].NotRead = ""
		setPublicKey(&p.keys[at], described.public)
		p.keys[at].Use = pair.use
	}
}

// add lists the key in a file, unless it is listed already or the file has no key.
func (p *programKeys) add(file, program, use string) {
	file = p.asFound(file)
	if p.listed[file] {
		return
	}
	key := keyIn(file, program)
	if !isFullPath(file) {
		key.NotRead = "the settings do not give its full path"
	} else {
		described, err := describeBackupKey(inRoot(p.root, file))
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
		p.noteListed(file, program, described)
	}
	if key.Algorithm != "" {
		key.Use = use
	}
	p.noteListed(file, program, backupKey{})
	p.keys = append(p.keys, key)
}

// asFound writes a path from a program's settings as the search of the disk does, so that one file
// is not taken for two: "C:/keys/a.pem" is C:\keys\a.pem on Windows, and "/srv//a.pem" is /srv/a.pem.
//
// On Windows a path can also leave out the drive, as in "/keys/a.pem". It is then on the drive that
// Hordwise runs from, which is also where such a file is opened. Under another root there are no
// drives, and the path only loses what is superfluous.
//
// A path that is not a full one on this system is left as it is.
func (p *programKeys) asFound(file string) string {
	if filepath.IsAbs(file) {
		return filepath.Clean(file)
	}
	if !strings.HasPrefix(file, "/") {
		return file
	}
	if p.root == "" || p.root == "/" {
		if full, err := filepath.Abs(file); err == nil {
			return full
		}
	}
	return path.Clean(file)
}

// noteListed keeps a file from being listed again, here or by certfiles, which is also told of the
// key if there is a certificate for it: others can have copies of that.
func (p *programKeys) noteListed(file, program string, described backupKey) {
	if !p.listed[file] {
		p.listed[file] = true
		p.work.Note(certfiles.ListedKeyTopic, file)
	}
	if described.identity == "" {
		return
	}
	topic := certfiles.BackupKeyTopic
	if program == encryptionkeyreport.ProgramEyaml {
		topic = certfiles.EyamlKeyTopic
	}
	p.work.Note(topic, described.identity)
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
