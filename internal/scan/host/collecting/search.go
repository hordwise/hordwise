package collecting

// What a collector may do in the disk search.

import (
	"io/fs"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
)

// Recogniser is implemented by what reads for a finder whose things are files that the disk search offers it.
type Recogniser interface {
	// Wants is the search's cheap question, asked of every file before it
	// is opened: from the path and the directory entry alone (its name,
	// mode and size), could this be one of the kind? It must not open the
	// file, so that a search of a million files stays quick.
	Wants(path string, entry fs.DirEntry) bool

	// Recognise opens a file Wants said yes to and, if it is of the kind,
	// adds what it found to the report. taken says that no other check of
	// the search applies to the file, and the other finders are not offered
	// it.
	Recognise(report *machinereport.Report, path, full string, found Found) (taken bool)
}

// Filed is implemented by what reads for a finder whose things are files.
type Filed interface {
	// Files are the report's paths of the kind, which the scan looks for in
	// containers and among what running programs use.
	Files(report *machinereport.Report) []string
}

// Searcher is implemented by a finder that does more in the disk search than
// answer Wants and Recognise: it reads files by their names or places before
// the other finders are offered them (cryptography libraries), and looks at
// every file that is not stopped (a library built into a program), keeping
// what it learns across files, such as which programs need which library. A
// stateless finder makes one Search for each scan.
type Searcher interface {
	Search(report *machinereport.Report, root string, found Found) Search
}

// Search is a finder's part of one disk search.
type Search interface {
	// ByName reads a file that its name or place picks out, and says what
	// the search does next with it.
	ByName(path, full string, entry fs.DirEntry) Outcome

	// Inspect looks at a file no check stopped, whatever else it is.
	Inspect(path, full string, entry fs.DirEntry)

	// Finish is called when the walk is over. The report's DiskSearch is
	// already there, for the search's own counts.
	Finish()
}

// Outcome is what a Search says about a file it was offered by name.
type Outcome int

// Found is what the disk search gives a finder to pass facts on with.
type Found interface {
	// Note records a file for a later stage of the scan, under a topic (see
	// Workspace): the Go programs that carry Go's own list of root
	// certificates, for the trust stores.
	Note(topic Topic, path string)

	// Unreadable says that a file the finder asked for could not be read
	// (a damaged archive); the search counts them in its summary.
	Unreadable()
}

// Folders is implemented by a finder with items that are folders (a Java
// installation) rather than files, or that stand for one (Erlang's TLS): a file
// inside one that a running program uses counts as the item's use, and a
// container's folder can be the whole installation. Such an item needs no Files.
type Folders interface {
	Folders(report *machinereport.Report) []string
}

const (
	// Continue: nothing picked the file out; the finders are offered it.
	Continue Outcome = iota
	// Handled: the file is read; the finders are not offered it, but
	// Inspect still looks at it.
	Handled
	// Stop: nothing more is done with the file (it was listed already, or
	// could not be read).
	Stop
)
