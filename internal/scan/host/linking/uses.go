package linking

// This file answers what a program uses a library for. A program's list of
// needed libraries says only that it loads one; the functions it takes from
// them are in its table of symbols. Some libraries hold both cryptography and
// TLS, and many programs load them for the cryptography alone.

import (
	"path/filepath"

	"github.com/hordwise/hordwise/internal/scan/host/programfile"
	"github.com/hordwise/hordwise/internal/scan/host/regularfile"
)

// UsersImport says whether any file that names the library at path in its
// own list takes a symbol that wanted accepts from elsewhere. Call it after
// Finish. known is false when that cannot be told: no file names the library,
// or one of them has no table this package reads (a Windows file).
func (g *Graph) UsersImport(path string, wanted func(symbol string) bool) (imports, known bool) {
	users := g.users[key(realPath(path))]
	for _, user := range users {
		found, read := importsSymbol(user, wanted)
		if found {
			return true, true
		}
		if !read {
			return false, false
		}
	}
	return false, len(users) > 0
}

// Needed says whether any file read asks for a library whose name wanted
// accepts. Call it after Finish.
func (g *Graph) Needed(wanted func(name string) bool) bool {
	for _, o := range g.objects {
		for _, name := range o.needed {
			if wanted(filepath.Base(name)) {
				return true
			}
		}
	}
	return false
}

// importsSymbol says whether an ELF file expects a library to supply a symbol that wanted
// accepts. read is false for a file whose table cannot be read.
func importsSymbol(path string, wanted func(symbol string) bool) (found, read bool) {
	file, err := regularfile.Open(path)
	if err != nil {
		return false, false
	}
	defer file.Close()
	f, err := programfile.ELF(file)
	if err != nil {
		return false, false
	}
	read = programfile.Imports(file, f, func(name string) bool {
		found = wanted(name)
		return found
	})
	return found, read
}
