// Package collecting is what a scan of this machine asks of the packages that read it (the
// collectors, in scan/host/collectors): how to read (Collecting), how to take part in the
// disk search (Recogniser, Searcher), and what else each may offer. It also has what the
// parts of one scan leave for each other (Workspace).
//
// A collector fills in a part of the report, and knows nothing of how it is judged or
// drawn. That is the work of the subjects (package subject), which know nothing of this: a
// report is all that the two share.
package collecting

import (
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/processreport"
)

// AfterRunning is implemented by a collector that says, once the running
// programs are known, whether what it found is in use (a certificate's
// service, for example). processes is nil when the running programs were not
// read (a scan of sample files). It runs after everything has been collected.
type AfterRunning interface {
	MarkUse(report *machinereport.Report, work *Workspace, processes *processreport.Result)
}

// Pathed is implemented by a collector of a part of the report whose findings are files or
// folders that may be inside a container or an image: the scan tells which
// container each is in.
type Pathed interface {
	// Paths are the report's paths of what it found.
	Paths(report *machinereport.Report) []string
}

// Unused is a Pathed collector whose files can be in an image without counting there:
// nothing in that image leads to the file any more.
type Unused interface {
	Pathed
	// UnusedIn gives those files, for the image with this name and these layers.
	UnusedIn(report *machinereport.Report, name string, layers []string) []string
}

// Collecting reads facts from the machine and puts them in the report.
//
// What reads for a finder (see Set) implements it if it also looks in the usual places
// before the disk search (the libraries in the system's library folders, and the
// configuration they use).
type Collecting interface {
	// Collect reads the facts under root ("/" for the real machine, or the
	// folder of a test's sample files). It is called once, after the
	// machine's FIPS mode is known, and for a part of the report after its
	// packages are too, unless a finder needs it earlier. A collector that
	// needs another's facts as well says which (see Needing). work is what
	// the scan's parts leave for each other (see Workspace).
	Collect(report *machinereport.Report, root string, work *Workspace)
}

// Watched is implemented by a collector of a part of the report that has files which
// running programs can be seen to use (SChannel's DLL, the programs of an SSH server or a VPN). For a finder,
// Filed and Folders say it.
type Watched interface {
	// WatchedFiles are the report's paths of those files.
	WatchedFiles(report *machinereport.Report) []string
}
