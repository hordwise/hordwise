package regularfile

import (
	"errors"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
)

// A Windows path that starts with two slashes is on another computer (\\\\name\\share), or is a
// device. Windows signs in to that computer as soon as a file there is looked at, as the
// person who runs Hordwise, and its owner can misuse the answer. Anyone who can write a file
// that the scan reads (a program, or settings that include others) could name one. So only the
// folders that the person running the scan asked for are looked in.

// ErrNetwork is the error for a file on another computer.
var ErrNetwork = errors.New("it is on another computer, and Hordwise looks there only when you name the folder with `--search-path`")

// asked are the folders on other computers that may be looked in, as plain gives them.
var asked atomic.Pointer[[]string]

// AllowNetwork lets the folders that the user named be read, if they are on other computers.
func AllowNetwork(folders []string) {
	allowed := []string{}
	for _, folder := range folders {
		if isNetwork(folder) {
			allowed = append(allowed, strings.TrimRight(plain(folder), `\`)+`\`)
		}
	}
	asked.Store(&allowed)
}

// notOnNetwork gives an error for a path on another computer.
func notOnNetwork(path string) error {
	if runtime.GOOS != "windows" || !isNetwork(path) {
		return nil
	}
	if allowed := asked.Load(); allowed != nil && isUnder(path, *allowed) {
		return nil
	}
	return &fs.PathError{Op: "open", Path: path, Err: ErrNetwork}
}

// isUnder says whether a path is one of the folders, or in one.
func isUnder(path string, folders []string) bool {
	path = plain(path) + `\`
	for _, folder := range folders {
		if strings.HasPrefix(path, folder) {
			return true
		}
	}
	return false
}

// plain writes a path in one way, as Windows does not tell these apart.
func plain(path string) string {
	return strings.ToLower(strings.ReplaceAll(filepath.Clean(path), "/", `\`))
}

// isNetwork says whether a Windows path starts as one of another computer, or of a device, does.
// A disk of this one can be written so too, for a long path: \\?\C:\folder.
func isNetwork(path string) bool {
	path = strings.ReplaceAll(path, "/", `\`)
	if !strings.HasPrefix(path, `\\`) && !strings.HasPrefix(path, `\??\`) {
		return false
	}
	rest := path[min(len(path), 4):]
	isDisk := (strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\??\`)) &&
		(len(rest) >= 2 && rest[1] == ':' || strings.HasPrefix(strings.ToLower(rest), "volume{"))
	return !isDisk
}
