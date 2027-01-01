package encryptionkeys

// The key that FreeBSD encrypts crash dumps with. When its kernel crashes, it can save a copy of
// its memory, which can have passwords and keys in it. dumpon(8) sets this up as the machine starts:
// it makes a symmetric key for the dump, and encrypts that key with an administrator's RSA public key.
// The start-up settings name the file, in one of two forms:
//
//	dumpon_flags="-k /etc/crash/public.pem"
//	dumppubkey="/etc/crash/public.pem"        # deprecated, but still read
//
// Only the settings and the public key are read, and never a dump. Tried with FreeBSD 15.1
// (2027-01-01): it accepts a PEM "PUBLIC KEY" with an RSA key of 2048 bits or more, and refuses
// elliptic curves, ML-KEM, certificates and private keys.

import (
	"errors"
	"io/fs"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// dumponOptions are dumpon's options that take a value.
const dumponOptions = "Ccgiks"

// readCrashDumps gives the key that FreeBSD's settings name for crash dumps, or nil if dumps are
// switched off or not encrypted.
func readCrashDumps(root string) (*encryptionkeyreport.Key, error) {
	values, err := sysconfig.RCValues(root, "dumpon", "dumpdev", "dumppubkey")
	if err != nil {
		return nil, err
	}
	file := dumponKey(values["dumpon_flags"])
	if deprecated := values["dumppubkey"]; deprecated != "" {
		file = deprecated // the start-up script puts it last, and the last one wins
	}
	if file == "" || strings.EqualFold(values["dumpdev"], "no") {
		return nil, nil
	}
	key := keyIn(file, encryptionkeyreport.ProgramDumpon)
	key.PublicOnly = true
	if !isFullPath(file) {
		key.NotRead = "the settings do not give its full path"
		return &key, nil
	}
	block, public, err := readPublicKey(inRoot(root, file))
	switch {
	case errors.Is(err, errNoKey), err == nil && block != "PUBLIC KEY":
		key.NotRead = "the file does not have a key that FreeBSD accepts"
	case errors.Is(err, fs.ErrNotExist):
		key.NotRead = "the file that the settings name does not exist"
	case err != nil:
		key.NotRead = whyNotOpened(err)
	default:
		setPublicKey(&key, public)
		key.Use = encryptionkeyreport.UseCrashDumps
	}
	return &key, nil
}

// dumponKey gives the file that dumpon's options name with -k, or "". Options can be written
// together, as in "-vk FILE", and a value can follow its option directly.
func dumponKey(flags string) (file string) {
	words := strings.Fields(flags)
	for i := 0; i < len(words); i++ {
		options, isOption := strings.CutPrefix(words[i], "-")
		if !isOption || options == "" || options == "-" {
			break // the options end here
		}
		for at, option := range options {
			if !strings.ContainsRune(dumponOptions, option) {
				continue
			}
			value := options[at+1:]
			if value == "" && i+1 < len(words) {
				i++
				value = words[i]
			}
			if option == 'k' {
				file = value
			}
			break
		}
	}
	return file
}
