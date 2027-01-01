package hostname

import "testing"

func TestIsPlain(t *testing.T) {
	for host, want := range map[string]bool{
		"www.example.com": true, "www.example.com.": true, "a_b-c.example": true, "bücher.example": true, "192.0.2.1": true,
		"2001:db8::1": true, "fe80::1%eth0": true, "fe80::1%$(id)": false, "fe80::1%-x": false,
		"": false, "-x": false, "a b": false, "a;id": false, "$(id)": false, "`id`": false, "a'b": false, "a\u2019b": false,
		"a|b": false, "a&b": false, "a/b": false, "a\nb": false, "a\u202eb": false, "a:b": false,
	} {
		if IsPlain(host) != want {
			t.Errorf("%q: want %v", host, want)
		}
	}
	for port, want := range map[string]bool{"443": true, "65535": true, "0": false, "65536": false, "+1": false, "": false, "1;id": false, "0x1": false} {
		if IsPort(port) != want {
			t.Errorf("port %q: want %v", port, want)
		}
	}
}
