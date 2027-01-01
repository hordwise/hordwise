package connect

import (
	"net"
	"strconv"
	"time"
)

// Within gives a Way that opens nothing any more once limit has passed from now. A scan makes
// hundreds of connections, each with a time limit of its own, and a server that answers each at
// the last moment could keep it busy for hours.
//
// It can be put around another of its kind, and then the first limit to pass counts.
func Within(way Way, limit time.Duration) Way {
	return within{way: orDirect(way), until: time.Now().Add(limit), limit: limit}
}

type within struct {
	way   Way
	until time.Time
	limit time.Duration
}

func (w within) Dial(network, address string, timeout time.Duration) (net.Conn, error) {
	if left := time.Until(w.until); left <= 0 {
		return nil, OutOfTime{w.limit}
	}
	return w.way.Dial(network, address, timeout)
}

func (w within) ListenPacket() (net.PacketConn, error) {
	if time.Until(w.until) <= 0 {
		return nil, OutOfTime{w.limit}
	}
	return w.way.ListenPacket()
}

// OutOfTime is the error of a Way that Within made, after its time. Like the error of a
// server that does not answer it is a net.Error and a timeout, since that is how a scanner must
// take it: nothing is known of what it was about to ask.
type OutOfTime struct{ limit time.Duration }

var _ net.Error = OutOfTime{}

func (e OutOfTime) Error() string {
	length := e.limit.String()
	if minutes := int(e.limit / time.Minute); minutes > 1 && e.limit%time.Minute == 0 {
		length = strconv.Itoa(minutes) + " minutes"
	} else if e.limit == time.Minute {
		length = "a minute"
	}
	return "it took longer than " + length + ", as the server answered slowly"
}

func (OutOfTime) Timeout() bool   { return true }
func (OutOfTime) Temporary() bool { return false }
