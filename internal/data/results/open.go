package results

// A scan often runs as root (administrator), and the results file is by
// default in the current folder. If another user can write to that folder,
// they could make the name a link to any file, for root to add a line to, or
// create the file first and then read the report written into it. So a run
// with those rights checks a results file before adding to it: openForAppend
// (open_other.go, open_windows.go) gives these errors.

// Unsuitable is why a results file must not be added to, although the system would allow
// it. It is a sentence without its full stop, or more than one.
type Unsuitable string

func (u Unsuitable) Error() string { return string(u) }

const (
	errLink       = Unsuitable("The file is a link, which Dernspur does not follow when it runs as root or administrator. " + elsewhere)
	errSecondName = Unsuitable("The file has a second name (a hard link), and Dernspur does not add to such a file when it runs as root or administrator. " + elsewhere)
	errOwner      = Unsuitable("The file belongs to another user, who could read what Dernspur adds to it. " + elsewhere)
	// errUTF16 is for a results file that PowerShell wrote.
	errUTF16 = Unsuitable("The file is UTF-16 text, which Windows PowerShell makes when you redirect using \">\", while Dernspur only writes UTF-8 text. " +
		"Dernspur can still read this file, but new results need to be sent to a different file")

	elsewhere = "New results need to be sent to a different file"
)
