package protocol

import (
	"slices"
	"strings"
)

// Scannings is all the protocols with a part of the report of their own that a scan knows,
// in the order that they are listed in.
type Scannings []Scanning

// first gives the first protocol that something is true of, or nil.
func (set Scannings) first(is func(Scanning) bool) Scanning {
	if i := slices.IndexFunc(set, is); i >= 0 {
		return set[i]
	}
	return nil
}

// Named gives the protocol with this name (--protocol), or nil if there is none.
func (set Scannings) Named(protocol string) Scanning {
	return set.first(func(s Scanning) bool { return s.Protocol() == protocol })
}

// OnPort gives the protocol whose usual port is this, or nil. A silent server on that port
// is taken to speak it.
func (set Scannings) OnPort(port string) Scanning {
	return set.first(func(s Scanning) bool { return slices.Contains(s.Ports(), port) })
}

// OnUDPPort gives the protocol that runs over UDP on this port, or nil.
func (set Scannings) OnUDPPort(port string) Scanning {
	return set.first(func(s Scanning) bool { return slices.Contains(s.UDPPorts(), port) })
}

// ByGreeting gives the protocol whose servers start their first message with this
// greeting, or that recognises it (Recognising), or nil. Such a server speaks first, so it is recognised without being asked
// anything.
func (set Scannings) ByGreeting(greeting string) Scanning {
	return set.first(func(s Scanning) bool {
		if r, recognises := s.(Recognising); recognises && r.Recognises([]byte(greeting)) {
			return true
		}
		return s.Greeting() != "" && strings.HasPrefix(greeting, s.Greeting())
	})
}
