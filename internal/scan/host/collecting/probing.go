package collecting

// Which of the machine's own services are to be connected to.

import (
	"github.com/dernspur/dernspur/internal/data/report/processreport"
	"github.com/dernspur/dernspur/internal/data/report/servicereport"
	"github.com/dernspur/dernspur/internal/util/connect"
)

// Probing is a collector that wants this machine's own
// services connected to. The host scan asks it which ports, connects to them
// (only if the user asked for that) and puts the results in the report: a
// collector reads this machine, and leaves the network to package scanner.
type Probing interface {
	// Targets lists the listening ports, from the running programs. One
	// with NotChecked set is not to be connected to.
	Targets(processes processreport.Result) []ProbeTarget
}

// ReportService is the report's entry for a listening port. It has this name
// so that it can be embedded: a Service has a field called Service, which an
// embedded field of that name would hide.
type ReportService = servicereport.Service

// ProbeTarget is a listening port that a Probing collector wants connected to:
// the report's entry for it, and what the connecting needs to know that the
// report does not keep.
type ProbeTarget struct {
	ReportService

	// Home is the folder the configuration of a Java application server is
	// under, where it could be told (see Service.Application).
	Home string

	// Via is how to connect to the port (package connect): from inside its
	// container's network for a service in a container, and nil, the
	// ordinary way, for one of the machine's own.
	Via connect.Way

	// IsMySQLServer is set when the listener is the MySQL or MariaDB server
	// itself, on loopback, where it does not count connections. Any other
	// port that turns out to speak MySQL is not probed.
	IsMySQLServer bool

	// Speaks is the protocol the port was found to speak the first time it
	// was scanned, as scanner.Options has it, or "" before that. A port is
	// asked again for each host name it serves, and this saves listening for
	// a greeting every time, which takes two seconds.
	Speaks string
}
