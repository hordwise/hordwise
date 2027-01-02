package encryptionkeys

// The keys of hiera-eyaml, which keeps passwords encrypted in the settings that Puppet gives to
// machines. Those settings are usually in git, where many people can copy them.
//
// "eyaml createkeys" writes private_key.pkcs7.pem, and public_key.pkcs7.pem, which is a certificate
// with no names in it. Each password is encrypted with AES, and that AES key with RSA. Nothing but
// RSA is accepted (version 5.0.1, read and tried). Files of other names are named in the settings:
//
//   - Puppet's hiera.yaml, for the whole machine, an environment or a module.
//   - /etc/eyaml/config.yaml and ~/.eyaml/config.yaml, for the command.
//
// The settings can also name environment variables that hold the keys. Those are not read.

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
)

// eyamlPair is the usual names of its keys.
var eyamlPair = keyPair{encryptionkeyreport.ProgramEyaml, encryptionkeyreport.UseEncryption, "private_key.pkcs7.pem", "public_key.pkcs7.pem"}

// isEyamlSettings says whether a file can name hiera-eyaml's keys, by its name.
func isEyamlSettings(path string) bool {
	return hasName(path, "hiera.yaml") || hasName(path, "eyaml", "config.yaml") || hasName(path, ".eyaml", "config.yaml")
}

// eyamlSettings are the files that the settings name, "" for none.
type eyamlSettings struct{ private, public string }

// The settings that name them. Older versions of Hiera have a colon before each.
const (
	eyamlPrivate = "pkcs7_private_key"
	eyamlPublic  = "pkcs7_public_key"
)

// parseEyaml reads the two settings, and drops everything else as it passes over it, as settings
// for other programs can be in the file. It knows only as much of YAML as that needs: a setting is
// on a line of its own. If a file has several levels with keys of their own, each is given.
func parseEyaml(data io.ByteReader) []eyamlSettings {
	all, current := []eyamlSettings{}, eyamlSettings{}
	take := func(into *string, value string) {
		if *into != "" { // the next level
			all = append(all, current)
			current = eyamlSettings{}
		}
		*into = value
	}
	for len(all) < maxMasterKeys {
		name, end, err := eyamlName(data)
		value := ""
		if err == nil && end == ':' && (name == eyamlPrivate || name == eyamlPublic) {
			value, err = eyamlValue(data)
		} else if err == nil && end != '\n' {
			err = skipLine(data)
		}
		switch {
		case value == "":
		case name == eyamlPrivate:
			take(&current.private, value)
		default:
			take(&current.public, value)
		}
		if err != nil {
			break
		}
	}
	if current != (eyamlSettings{}) {
		all = append(all, current)
	}
	return all
}

// eyamlName reads a line up to the end of its first word, and gives the word and what ended it.
// It gives up, with "", at the first letter that neither setting has in that place.
func eyamlName(data io.ByteReader) (string, byte, error) {
	name := ""
	for {
		c, err := data.ReadByte()
		switch {
		case err != nil:
			return "", 0, err
		case name == "" && strings.IndexByte(" \t-:'\"", c) >= 0:
		case c == '\'' || c == '"': // after the name
		case strings.HasPrefix(eyamlPrivate, name+string(rune(c))) || strings.HasPrefix(eyamlPublic, name+string(rune(c))):
			name += string(rune(c))
		case c == ':':
			return name, c, nil
		default:
			return "", c, nil
		}
	}
}

// eyamlValue reads the rest of a line as a value: without quotation marks or a comment.
func eyamlValue(data io.ByteReader) (string, error) {
	text := []byte{}
	var err error
	for len(text) < maxSettingValue {
		var c byte
		if c, err = data.ReadByte(); err != nil || c == '\n' {
			break
		}
		text = append(text, c)
	}
	value := strings.TrimSpace(string(text))
	if value != "" && (value[0] == '"' || value[0] == '\'') {
		value, _, _ = strings.Cut(value[1:], value[:1])
		return value, err
	}
	value, _, _ = strings.Cut(value, " #")
	return strings.TrimSpace(value), err
}

// readEyamlSettings lists the keys that a settings file names and this machine has. Settings are
// often copied to machines without the keys, and paths in them can depend on where the command is
// run, or on which machine asks: those say nothing about this one.
func (p *programKeys) readEyamlSettings(file string) error {
	data, closer, err := openSlowly(inRoot(p.root, file))
	if err != nil {
		return err
	}
	defer closer.Close()
	here := func(path string) bool {
		if !isFullPath(path) || strings.Contains(path, "%{") {
			return false
		}
		_, err := os.Stat(inRoot(p.root, path))
		return !errors.Is(err, fs.ErrNotExist)
	}
	for _, named := range parseEyaml(data) {
		switch private, public := here(named.private), here(named.public); {
		case private && public:
			p.addPair(named.private, named.public, eyamlPair)
		case private:
			p.add(named.private, eyamlPair.program, eyamlPair.use)
		case public:
			p.add(named.public, eyamlPair.program, eyamlPair.use)
		}
	}
	return nil
}
