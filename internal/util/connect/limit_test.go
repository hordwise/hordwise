package connect

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestWithin(t *testing.T) {
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	try := func(way Way) error {
		conn, err := Dial(way, "tcp", server.Addr().String(), time.Second)
		if err == nil {
			conn.Close()
		}
		return err
	}
	if err := try(Within(nil, time.Minute)); err != nil {
		t.Error(err)
	}
	// The shorter limit counts, whichever is outside.
	for name, way := range map[string]Way{"one": Within(nil, 0), "inside": Within(Within(nil, 0), time.Minute), "outside": Within(Within(nil, time.Minute), 0)} {
		err := try(way)
		var network net.Error
		if !errors.As(err, new(OutOfTime)) || !errors.As(err, &network) || !network.Timeout() {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := ListenPacket(way); !errors.As(err, new(OutOfTime)) {
			t.Errorf("%s: a socket: %v", name, err)
		}
	}
	for limit, want := range map[time.Duration]string{20 * time.Minute: "20 minutes", time.Minute: "a minute", 90 * time.Second: "1m30s"} {
		if got := (OutOfTime{limit}).Error(); got != "it took longer than "+want+", as the server answered slowly" {
			t.Error(got)
		}
	}
}
