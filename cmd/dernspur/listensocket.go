package main

// The socket that "dernspur listen" waits on: reading its address, and saying
// where it listens or why it cannot.

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/dernspur/dernspur/internal/scan/listener"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// listeningAddress reads the address to listen on: ":8443", "10.0.0.5:8443" or
// only "8443". It gives it in the form package net takes.
func listeningAddress(typed string) (string, error) {
	host, port, err := net.SplitHostPort(typed)
	if _, notNumber := strconv.Atoi(typed); notNumber == nil {
		host, port, err = "", typed, nil
	}
	if err != nil {
		return "", fmt.Errorf("could not read %q as an address to listen on. Give a port with a colon before it, such as :8443, or an address and a port", typed)
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 0 || number > 65535 { // 0 lets the system choose one
		return "", fmt.Errorf("%q is not a port. Use a number from 1 to 65535", port)
	}
	return net.JoinHostPort(host, strconv.Itoa(number)), nil
}

// placeName names an address that is listened on: "port 8443", or "10.0.0.5 port
// 8443". network goes before "port", as in "UDP port 500", and is "" for TCP.
func placeName(address, network string) string {
	host, port, _ := net.SplitHostPort(address)
	name := strings.TrimSpace(network + " port " + port)
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		return name // every address of this machine
	}
	return host + " " + name
}

// waitingFor says that listening has started. clients names their protocol, ""
// if it can be any, and count is how many are wanted, 0 for no limit.
func waitingFor(place, clients string, count int) string {
	who := "any number of clients"
	switch {
	case count > 0:
		who = wording.Count(count, strings.TrimSpace(clients+" client"))
	case clients != "":
		who = clients + " clients"
	}
	return "Listening on " + place + " for " + who + ". To stop, press Ctrl-C."
}

// The numbers Windows gives these errors (WSAEADDRINUSE and WSAEADDRNOTAVAIL): Go's
// own names do not match them there, and no other system uses numbers this high.
const (
	windowsInUse        = syscall.Errno(10048)
	windowsNotAvailable = syscall.Errno(10049)
)

// cannotListen says why a socket could not be opened, and what to do.
func cannotListen(err error, address, network string) error {
	is := func(numbers ...syscall.Errno) bool {
		return slices.ContainsFunc(numbers, func(number syscall.Errno) bool { return errors.Is(err, number) })
	}
	host, port, _ := net.SplitHostPort(address)
	number, _ := strconv.Atoi(port)
	place := placeName(address, network)
	switch {
	case errors.Is(err, fs.ErrPermission) && number < 1024 && runtime.GOOS != "windows":
		return fmt.Errorf("could not listen on %s, as this needs root. Run Dernspur as root, or choose a port above 1023", place)
	case is(syscall.EADDRINUSE, windowsInUse):
		return fmt.Errorf("could not listen on %s, as another program is using it. Stop that program, or choose another port", place)
	case is(syscall.EADDRNOTAVAIL, windowsNotAvailable):
		return fmt.Errorf("could not listen on %s, as this machine does not have that address. To listen on all its addresses, give only the port, as in \":%s\"", host, port)
	}
	var operation *net.OpError
	if errors.As(err, &operation) {
		err = operation.Err // without "listen tcp :8443:"
	}
	return fmt.Errorf("could not listen on %s (%w)", place, err)
}

// openSocket opens the socket for the clients of a protocol, and says so: UDP for
// some (IKE, for VPNs), TCP for the rest. serve waits for the clients.
func openSocket(address string, options listener.Options) (socket interface{ Close() error }, serve func(handle clientHandler) error, err error) {
	_, port, _ := net.SplitHostPort(address)
	if listener.UsesUDP(options.Protocol, port) {
		udp, err := net.ListenPacket("udp", address)
		if err != nil {
			return nil, nil, cannotListen(err, address, "UDP")
		}
		fmt.Fprintln(stderr, waitingFor(placeName(udp.LocalAddr().String(), "UDP"), listener.ClientsName(options.Protocol, port), options.Count))
		return udp, func(handle clientHandler) error { return listener.ServeUDP(udp, options, handle) }, nil
	}
	tcp, err := net.Listen("tcp", address)
	if err != nil {
		return nil, nil, cannotListen(err, address, "")
	}
	fmt.Fprintln(stderr, waitingFor(placeName(tcp.Addr().String(), ""), "", options.Count))
	return tcp, func(handle clientHandler) error { return listener.Serve(tcp, options, handle) }, nil
}
