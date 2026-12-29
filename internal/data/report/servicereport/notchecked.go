package servicereport

import "slices"

// Why Dernspur chose not to connect to a port. A report puts each after "was not
// checked, as".
const (
	NotRecognised = "neither the port nor its program is known to use TLS"
	PlainHTTP     = "it is the standard port for HTTP without encryption"
	WouldBeBanned = "MySQL and MariaDB block an address after unfinished connections, and Dernspur connects to one only if it listens on loopback"
	MayBeBanned   = "MySQL and MariaDB block an address after unfinished connections, and this port may lead to one in a container or on another machine"
)

// NotTried says whether a port has no result because Dernspur chose not to connect to
// it, and not because of what came back.
func NotTried(why string) bool {
	return slices.Contains([]string{NotRecognised, PlainHTTP, WouldBeBanned, MayBeBanned}, why)
}

// NoneAccepted starts the reason for a port that was tried, and accepted no TLS. What the
// scan saw can follow, after a colon.
const NoneAccepted = "no TLS connection was accepted"
