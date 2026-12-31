package main

import (
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestListeningAddress(t *testing.T) {
	for typed, want := range map[string]string{":8443": ":8443", "8443": ":8443", "0443": ":443", "10.0.0.5:22": "10.0.0.5:22", "[::1]:22": "[::1]:22", ":0": ":0"} {
		if got, err := listeningAddress(typed); err != nil || got != want {
			t.Errorf("%q: %q, %v", typed, got, err)
		}
	}
	for typed, want := range map[string]string{"example.com": "could not read", "::1": "could not read", "": "could not read",
		":99999": `"99999" is not a port`, "99999": `"99999" is not a port`, "-1": `"-1" is not a port`, ":https": `"https" is not a port`} {
		if _, err := listeningAddress(typed); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", typed, err, want)
		}
	}
}

func TestWaitingFor(t *testing.T) {
	for want, got := range map[string]string{
		"Listening on port 8443 for 1 client. To stop, press Ctrl-C.":                        waitingFor(placeName("[::]:8443", ""), "", 1),
		"Listening on 127.0.0.1 port 8443 for any number of clients. To stop, press Ctrl-C.": waitingFor(placeName("127.0.0.1:8443", ""), "", 0),
		"Listening on UDP port 500 for IKE (VPN) clients. To stop, press Ctrl-C.":            waitingFor(placeName("0.0.0.0:500", "UDP"), "IKE (VPN)", 0),
		"Listening on ::1 UDP port 500 for 2 IKE (VPN) clients. To stop, press Ctrl-C.":      waitingFor(placeName("[::1]:500", "UDP"), "IKE (VPN)", 2),
	} {
		if got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	}
}

func TestCannotListen(t *testing.T) {
	failed := func(number error) error {
		return &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", number)}
	}
	low := "could not listen on port 443, as this needs root. Run Hordwise as root, or choose a port above 1023"
	if runtime.GOOS == "windows" {
		low = "could not listen on port 443 (bind: "
	}
	for _, c := range []struct {
		err                    error
		address, network, want string
	}{
		{failed(syscall.EACCES), ":443", "", low},
		{failed(syscall.EACCES), ":8443", "", "could not listen on port 8443 (bind: "},
		{failed(syscall.EADDRINUSE), ":500", "UDP", "could not listen on UDP port 500, as another program is using it. Stop that program, or choose another port"},
		{failed(windowsInUse), "10.0.0.5:22", "", "could not listen on 10.0.0.5 port 22, as another program is using it."},
		{failed(windowsNotAvailable), "192.0.2.1:8443", "", "could not listen on 192.0.2.1, as this machine does not have that address. To listen on all its addresses, give only the port, as in \":8443\""},
		{errors.New("other"), ":1", "", "could not listen on port 1 (other)"},
	} {
		if got := cannotListen(c.err, c.address, c.network).Error(); !strings.HasPrefix(got, c.want) {
			t.Errorf("got  %q\nwant %q", got, c.want)
		}
	}
}
