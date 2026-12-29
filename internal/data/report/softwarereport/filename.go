package softwarereport

import "strings"

// FileName is the last part of a path. A report from Windows can be read on
// another system, whose filepath.Base does not know its slashes.
func FileName(path string) string { return path[strings.LastIndexAny(path, `/\`)+1:] }
