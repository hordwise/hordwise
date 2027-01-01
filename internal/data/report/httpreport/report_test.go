package httpreport

import "testing"

func TestHTTP3Target(t *testing.T) {
	tests := []struct {
		advert, host, port string
		ok                 bool
	}{
		{`h3=":443"; ma=86400`, "", "443", true},
		{`h3=":8443"`, "", "8443", true},
		{`h3="QUIC.example.com:443"; ma=3600; persist=1`, "quic.example.com", "443", true},
		{`h3="[2001:db8::1]:443"`, "2001:db8::1", "443", true},
		{`h3="example.com"`, "", "", false},
		{`h3=`, "", "", false},
		// These would go into a command to copy.
		{`h3="a$(id).example.com:443"`, "", "", false},
		{`h3=":443|id"`, "", "", false},
	}
	for _, test := range tests {
		host, port, err := HTTP3Target(test.advert)
		if host != test.host || port != test.port || (err == nil) != test.ok {
			t.Errorf("%s: got %q %q %v", test.advert, host, port, err)
		}
	}
}
