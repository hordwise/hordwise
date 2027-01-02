package rustdesk

// RustDesk's settings are TOML, as its own program writes it: a line for each value, and the options in
// a table of their own. Only the lines that matter here are read. The others hold the computer's ID, its
// password and the secret key, and nothing of them is kept.
//
//	RustDesk2.toml:  [options]
//	                 direct-server = 'Y'
//	                 direct-access-port = '21118'
//
//	RustDesk.toml:   key_pair = [
//	                     [
//	                     12,

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/scan/host/rootfs"
)

// maxFile is far more than any of the files needs.
const maxFile = 1 << 20

var errTooLarge = errors.New("the file is too large to be RustDesk's")

// read reads a file. The caller clears it, as it can hold secrets.
func read(root, file string) ([]byte, error) {
	data, err := rootfs.ReadFile(root, file, maxFile)
	if err == nil && data == nil {
		err = errTooLarge
	}
	return data, err
}

// readSettings reads the program's options.
func readSettings(root, file string) (rustdeskreport.Settings, error) {
	data, err := read(root, file)
	if err != nil {
		return rustdeskreport.Settings{}, err
	}
	defer clear(data)
	return parseSettings(data), nil
}

// parseSettings finds the options about direct IP access. Without them it is off. One that stops the
// program's service stops direct access too.
func parseSettings(data []byte) rustdeskreport.Settings {
	on, stopped, port, inOptions := false, false, 0, false
	for line := range bytes.Lines(data) {
		line = bytes.TrimSpace(line)
		if bytes.HasPrefix(line, []byte("[")) {
			inOptions = string(line) == "[options]"
			continue
		}
		name, value, found := bytes.Cut(line, []byte("="))
		if !inOptions || !found {
			continue
		}
		switch strings.Trim(string(bytes.TrimSpace(name)), `"'`) {
		case "direct-server":
			on = text(value) == "Y"
		case "stop-service":
			stopped = text(value) == "Y"
		case "direct-access-port":
			port, _ = strconv.Atoi(text(value)) // the program ignores what is not a number too
		}
	}
	if !on || stopped {
		return rustdeskreport.Settings{}
	}
	if port <= 0 || port > 65535 {
		port = rustdeskreport.PortDirect
	}
	return rustdeskreport.Settings{DirectAccess: true, Port: scalar.Port(port)}
}

// text is a value without its quotation marks.
func text(value []byte) string { return strings.Trim(string(bytes.TrimSpace(value)), `"'`) }

// keyPair is the start of a key pair that is not empty: a list of two lists of numbers, the secret key
// and the public one.
var keyPair = regexp.MustCompile(`(?m)^key_pair\s*=\s*\[\s*\[\s*[0-9]`)

// readProgramKey says whether the program has made its key.
func readProgramKey(root, file string) (bool, error) {
	data, err := read(root, file)
	if err != nil {
		return false, err
	}
	defer clear(data)
	return keyPair.Match(data), nil
}

// readServerKey says whether a file has a server's key: the base64 of an Ed25519 private key. Another
// program's key can have the same name (OpenSSH's does).
func readServerKey(root, file string) (bool, error) {
	data, err := read(root, file)
	if err != nil {
		return false, err
	}
	defer clear(data)
	return isServerKey(data), nil
}

func isServerKey(data []byte) bool {
	data = bytes.TrimSpace(data)
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
	defer clear(decoded)
	n, err := base64.StdEncoding.Decode(decoded, data)
	return err == nil && n == ed25519.PrivateKeySize
}
