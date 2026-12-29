package results

// A scan often runs as root (administrator), and the results file is by
// default in the current folder. If another user can write to that folder,
// they could make the name a link to any file, for root to add a line to, or
// create the file first and then read the report written into it. So a run
// with those rights checks a results file before adding to it: openForAppend
// (open_other.go, open_windows.go) gives these errors.

import "errors"

var (
	errLink       = errors.New("it is a link, which Dernspur does not follow when it runs as root or administrator")
	errSecondName = errors.New("it has a second name (a hard link), and Dernspur does not add to such a file when it runs as root or administrator")
	errOwner      = errors.New("it belongs to another user, who could read what Dernspur adds to it")
)
