package protocol

import "testing"

// madeUpScanning has only the methods the set asks for.
type madeUpScanning struct {
	Scanning
	name, greeting string
	tcp, udp       []string
}

func (s madeUpScanning) Protocol() string   { return s.name }
func (s madeUpScanning) Greeting() string   { return s.greeting }
func (s madeUpScanning) Ports() []string    { return s.tcp }
func (s madeUpScanning) UDPPorts() []string { return s.udp }

// TestFindingScannings: what a port or a greeting is taken for. One that no
// protocol claims gives nothing, not the first in the list.
func TestFindingScannings(t *testing.T) {
	set := Scannings{
		madeUpScanning{name: "quiet", udp: []string{"500", "4500"}},
		madeUpScanning{name: "loud", greeting: "HELLO ", tcp: []string{"5900", "5901"}},
	}
	protocol := func(s Scanning) string {
		if s == nil {
			return ""
		}
		return s.Protocol()
	}
	for _, c := range []struct{ what, got, want string }{
		{"by name", protocol(set.Named("loud")), "loud"},
		{"by a name not there", protocol(set.Named("other")), ""},
		{"TCP 5901", protocol(set.OnPort("5901")), "loud"},
		{"TCP 500", protocol(set.OnPort("500")), ""},
		{"UDP 4500", protocol(set.OnUDPPort("4500")), "quiet"},
		{"UDP 5900", protocol(set.OnUDPPort("5900")), ""},
		{"greeting", protocol(set.ByGreeting("HELLO there")), "loud"},
		{"another greeting", protocol(set.ByGreeting("220 mail")), ""},
		{"no greeting", protocol(set.ByGreeting("")), ""},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.what, c.got, c.want)
		}
	}
}
