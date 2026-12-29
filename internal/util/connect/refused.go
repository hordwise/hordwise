package connect

import (
	"errors"
	"net"
	"syscall"
)

// The numbers Windows gives these errors (WSAECONNREFUSED and so on). Go's own
// syscall.ECONNREFUSED does not match them there, and no other system uses numbers
// this high, so they can be looked for everywhere.
const (
	windowsNetworkUnreachable = syscall.Errno(10051)
	windowsRefused            = syscall.Errno(10061)
	windowsHostUnreachable    = syscall.Errno(10065)
)

// What a report says of a server that no connection could be made to.
const (
	NotListening = "nothing is listening on this port, or a firewall is refusing connections to it"
	Unreachable  = "Dernspur could not connect to the server. It may be switched off, or a firewall may be blocking this port. " +
		"If it answered a moment ago, it may be blocking the scanning machine for connecting too often. Try again in a few minutes"
)

// Explain words a connection's error for a report: why it could not be made, if that
// is what happened, with the system's own words after it.
func Explain(err error) string {
	var network *net.OpError
	switch {
	case !errors.As(err, &network) || network.Op != "dial":
		return err.Error()
	case Refused(err):
		return NotListening + ": " + err.Error()
	case NoRoute(err) || network.Timeout():
		return Unreachable + " (" + err.Error() + ")"
	}
	return err.Error()
}

// Refused says whether a connection failed because it was refused at once: nothing
// listens on the port, or a firewall answers for it.
func Refused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, windowsRefused)
}

// NoRoute says whether a connection failed because the network has no way to the
// address, or nothing there answered.
func NoRoute(err error) bool {
	for _, number := range []syscall.Errno{syscall.EHOSTUNREACH, syscall.ENETUNREACH, windowsHostUnreachable, windowsNetworkUnreachable} {
		if errors.Is(err, number) {
			return true
		}
	}
	return false
}
