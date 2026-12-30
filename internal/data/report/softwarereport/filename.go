package softwarereport

import (
	"path"
	"strings"
)

// A report from Windows can be read on another system, whose filepath package does not know
// Windows' slashes. Anything that takes a path of a report apart uses these instead.

// FileName is the last part of a path.
func FileName(path string) string { return path[strings.LastIndexAny(path, `/\`)+1:] }

// InFolder says whether a file is directly in a folder.
func InFolder(file, folder string) bool {
	slashes := strings.NewReplacer(`\`, "/")
	return path.Dir(slashes.Replace(file)) == path.Clean(slashes.Replace(folder))
}
