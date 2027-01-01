package encryptionkeys

// age's keys ("identities"), which SOPS uses too. A file has one on each line, as text:
//
//	# created: 2027-01-01T12:00:00Z
//	# public key: age1...
//	AGE-SECRET-KEY-1...
//
// How a key starts says what kind it is (age's source and its specification, c2sp.org/age; tried
// with age 1.3 and 1.4):
//
//   - AGE-SECRET-KEY-1: X25519;
//   - AGE-SECRET-KEY-PQ-1: ML-KEM-768 with X25519, since age 1.3, and what age 1.4 makes unless
//     told otherwise;
//   - AGE-PLUGIN-NAME-1: a key that another program keeps, such as one on a security key.
//
// age has no folder for its keys: whoever uses it names the file. SOPS looks in one of its own,
// sops/age/keys.txt in the user's folder of settings. The names here are those, and the ones
// that age's documentation, and guides to tools that use age, give.
//
// SSH keys, which age and SOPS accept as well, are under PRIVATE KEY FILES.

import (
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
)

// ageNames are the usual names of files with age's keys, in lower case.
var ageNames = []string{"key.txt", "keys.txt", "age.txt", "age.key", "age-key.txt", "age-keys.txt",
	".age-key.txt", "pq-key.txt", // sops-nix, for NixOS
	"identity.txt", "identities.txt", "identities"}

// mayBeAgeKeys says whether a file may have age's keys, by its name. Some of the names are common
// ones: what is in the file decides.
func mayBeAgeKeys(path string) bool {
	name := strings.ToLower(filepath.Base(filepath.ToSlash(path)))
	return slices.Contains(ageNames, name) || strings.HasSuffix(name, ".agekey")
}

// readAge reads the kinds of the keys in a file; none if it is not one of age's.
func readAge(root, file string) []encryptionkeyreport.Key {
	program, certain := encryptionkeyreport.ProgramAge, false
	if hasName(file, "sops", "age", "keys.txt") {
		program, certain = encryptionkeyreport.ProgramSOPS, true
	}
	data, closer, err := openSlowly(inRoot(root, file))
	if err != nil {
		if !certain { // it need not be a key at all
			return nil
		}
		key := keyIn(file, program)
		key.NotRead = whyNotOpened(err)
		return []encryptionkeyreport.Key{key}
	}
	defer closer.Close()
	keys := []encryptionkeyreport.Key{}
	for _, found := range parseAge(data) {
		key := keyIn(file, program)
		key.Line, key.Algorithm, key.NotRead = found.line, found.algorithm, found.notRead
		if key.Algorithm != "" {
			key.Use = encryptionkeyreport.UseEncryption
		}
		keys = append(keys, key)
	}
	return keys
}

// ageKey is a key as its line says it.
type ageKey struct {
	line               int
	algorithm, notRead string
}

// maxAgeStart is the most that is read of a line to know what it is. It leaves room for a
// plugin's name.
const maxAgeStart = 64

// maxAgeKeysInFile is a limit for a file that somebody made to fill the report.
const maxAgeKeysInFile = 100

// parseAge reads the start of each line, and drops the rest byte by byte. A file with a line that
// is not a comment or a key is not one of age's, and the reading stops there.
func parseAge(data io.ByteReader) []ageKey {
	keys := []ageKey{}
	for line := 1; len(keys) < maxAgeKeysInFile; line++ {
		key, isAge, err := readAgeLine(data)
		if !isAge {
			return nil
		}
		if key.algorithm != "" || key.notRead != "" {
			key.line = line
			keys = append(keys, key)
		}
		if err != nil {
			break // the end of the file
		}
	}
	return keys
}

// readAgeLine reads one line: a key, or an empty one for a comment or a blank line. isAge is
// false for anything else. err is set at the end of the file.
func readAgeLine(data io.ByteReader) (key ageKey, isAge bool, err error) {
	start := ""
	for len(start) < maxAgeStart {
		c, err := data.ReadByte()
		if err != nil || c == '\n' {
			return ageKey{}, strings.TrimSpace(start) == "", err
		}
		start += string(rune(c))
		if c == '#' && len(start) == 1 {
			return ageKey{}, true, skipLine(data)
		}
		if algorithm, notRead, known := ageKind(start); known {
			return ageKey{algorithm: algorithm, notRead: notRead}, true, skipLine(data)
		}
		couldBeKey := strings.HasPrefix(agePrefix, start) || strings.HasPrefix(start, agePrefix)
		if !couldBeKey && strings.TrimSpace(start) != "" {
			break
		}
	}
	return ageKey{}, false, nil
}

const (
	agePrefix    = "AGE-"
	agePluginKey = "AGE-PLUGIN-"
)

// ageKind says what kind of key a line is, if the start of it read so far tells. It is known at
// the "1" that comes before the secret.
func ageKind(start string) (algorithm, notRead string, known bool) {
	switch {
	case start == "AGE-SECRET-KEY-1":
		return "X25519", "", true
	case start == "AGE-SECRET-KEY-PQ-1":
		return "ML-KEM-768+X25519", "", true
	case !strings.HasSuffix(start, "-1"):
		return "", "", false
	}
	if name, isPlugin := strings.CutPrefix(strings.TrimSuffix(start, "-1"), agePluginKey); isPlugin && isPluginName(name) {
		return "", "it belongs to the age plugin " + strings.ToLower(name) + ", which decides the kind of key", true
	}
	if strings.HasPrefix(start, agePrefix) {
		return "", "it is a kind of age key that Hordwise does not know", true
	}
	return "", "", false
}

// isPluginName says whether a plugin's name is made only of what such names are: it is shown.
func isPluginName(name string) bool {
	return name != "" && strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") == ""
}

// skipLine drops what is left of a line.
func skipLine(data io.ByteReader) error {
	for {
		if c, err := data.ReadByte(); err != nil || c == '\n' {
			return err
		}
	}
}
