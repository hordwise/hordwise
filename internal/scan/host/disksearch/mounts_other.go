//go:build !linux && !windows && !freebsd && !darwin

package disksearch

// defaultStarts is where the walk starts when no folders are given.
func defaultStarts() []string { return []string{"/"} }

// skipFolders are the folders left out on systems that Dernspur can be built
// for but is not tested on. Network file systems are not recognised here.
func skipFolders(root string) map[string]string {
	return map[string]string{
		"/dev":  "holds no files on a disk",
		"/proc": "holds no files on a disk",
		"/net":  "network file systems",
		"/afs":  "network file system",
	}
}
