package regularfile

// Looking about without opening a file. In a running container a link put in
// the way (or swapped for another) must not lead out onto this machine's
// files, so these stay within the container as Open does. As there, links
// that start with "/" are refused: resolve them first.

import (
	"io/fs"
	"os"
	"path/filepath"
)

// Stat is os.Stat. On Windows, a file on a drive with no disc in it does not exist.
func Stat(path string) (os.FileInfo, error) {
	if err := notOnNetwork(path); err != nil {
		return nil, err
	}
	parts := runningContainer.FindStringSubmatch(path)
	if parts == nil {
		info, err := os.Stat(path)
		return info, emptyDrive(path, err)
	}
	root, err := os.OpenRoot(parts[1])
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Stat(parts[2])
}

// ReadDir is os.ReadDir.
func ReadDir(path string) ([]os.DirEntry, error) {
	if err := notOnNetwork(path); err != nil {
		return nil, err
	}
	parts := runningContainer.FindStringSubmatch(path)
	if parts == nil {
		return os.ReadDir(path)
	}
	root, err := os.OpenRoot(parts[1])
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return fs.ReadDir(root.FS(), filepath.ToSlash(parts[2]))
}

// Names lists what is in one of this machine's folders, in the order that the file system has
// it in, which ReadDir does not keep.
func Names(folder string) ([]string, error) {
	if err := notOnNetwork(folder); err != nil {
		return nil, err
	}
	// Should it have become a named pipe since it was looked at, this does not wait.
	file, err := os.OpenFile(folder, os.O_RDONLY|nonBlocking, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return file.Readdirnames(-1)
}

// Glob is filepath.Glob: the files matching a pattern, none if it is not a
// good one.
func Glob(pattern string) []string {
	if notOnNetwork(pattern) != nil {
		return nil
	}
	parts := runningContainer.FindStringSubmatch(pattern)
	if parts == nil {
		matches, _ := filepath.Glob(pattern)
		return matches
	}
	root, err := os.OpenRoot(parts[1])
	if err != nil {
		return nil
	}
	defer root.Close()
	matches, _ := fs.Glob(root.FS(), filepath.ToSlash(parts[2]))
	for i := range matches {
		matches[i] = parts[1] + "/" + matches[i]
	}
	return matches
}
