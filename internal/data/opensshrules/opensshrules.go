// Package opensshrules is which algorithms a list in OpenSSH's settings allows, from its
// text and OpenSSH's version. The scan uses it to choose which keys count, and the OpenSSH
// subjects to judge a report.
package opensshrules

import (
	"path"
	"strings"

	"github.com/dernspur/dernspur/internal/data/sshkey"
	"github.com/dernspur/dernspur/internal/util/vercmp"
)

// ListAllows says whether a list of algorithms, as written in a setting, allows
// one. inDefault says whether OpenSSH's own list has it, which counts if there
// is no setting, or one that starts with "+", "^" or "-".
func ListAllows(setting, name string, inDefault bool) bool {
	if setting == "" {
		return inDefault
	}
	switch names := strings.Split(strings.TrimLeft(setting, "+-^"), ","); setting[0] {
	case '-':
		return inDefault && !MatchesAny(names, name)
	case '+', '^':
		return inDefault || MatchesAny(names, name)
	default:
		return MatchesAny(names, name)
	}
}

// InDefaultKeys says whether OpenSSH's default lists of host keys and login keys
// have an algorithm: all of them but DSA from 7.0, RSA with SHA-1 from 8.8, and
// the post-quantum one before 10.6. A version that is not known counts as an
// old one for the first two.
func InDefaultKeys(name, version string) bool {
	switch name {
	case "ssh-dss":
		return !vercmp.AtLeast(version, 7, 0)
	case "ssh-rsa":
		return !vercmp.AtLeast(version, 8, 8)
	case sshkey.MLDSA44Ed25519:
		return !vercmp.Readable(version) || vercmp.AtLeast(version, 10, 6)
	}
	return true
}

// MatchesAny says whether a name matches any of the patterns (which may use
// "*" and "?"). One that starts with "!" is an exception: a name that matches
// it matches none of them.
func MatchesAny(patterns []string, name string) bool {
	matches := false
	for _, pattern := range patterns {
		pattern, except := strings.CutPrefix(strings.TrimSpace(pattern), "!")
		if ok, _ := path.Match(pattern, name); ok {
			if except {
				return false
			}
			matches = true
		}
	}
	return matches
}
