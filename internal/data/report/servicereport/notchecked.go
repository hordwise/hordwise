package servicereport

import "slices"

// Why Hordwise chose not to connect to a port. A report puts each after "was not
// checked, as".
const (
	NotRecognised = "neither the port nor its program is known to use TLS"
	PlainHTTP     = "it is the standard port for HTTP without encryption"
	WouldBeBanned = "it is MySQL or MariaDB, and Hordwise connects to those only on loopback. " + mayBlock
	MayBeBanned   = "it may lead to MySQL or MariaDB in a container or on another machine. " + mayBlock

	// NoTimeLeft is for a port that was not reached in the time the check may take.
	NoTimeLeft = "there was no time left for it, as other services answered slowly"

	mayBlock = "Both can block this machine's address after unfinished connections"
)

// NotTried says whether a port has no result because Hordwise chose not to connect to
// it, and not because of what came back.
func NotTried(why string) bool {
	return slices.Contains([]string{NotRecognised, PlainHTTP, WouldBeBanned, MayBeBanned}, why)
}

// NoneAccepted starts the reason for a port that was tried, and accepted no TLS. What the
// scan saw can follow, after a colon.
const NoneAccepted = "no TLS connection was accepted"

// UnknownProtocol is the reason for a port whose greeting did not say which protocol is
// spoken there.
const UnknownProtocol = "the protocol was not recognised"

// NamesThatAre starts a reason in NamesSkipped that is a kind of name: "names that are
// wildcards".
const NamesThatAre = "names that are "
