package starttls

// NoMachine, a remote desktop program, on port 4000. The client speaks first. Each side says only the
// version of its program, and TLS begins straight after, on the same connection (measured with
// NoMachine 10.3.10):
//
//	client: NXSH-10.3.10
//	server: NXD-10.3.10
//
// Lines end in a line feed alone. The server hangs up on anything else, and accepts any version: what it
// then offers in TLS is the same.

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	noMachineClient = "NXSH-"
	noMachineServer = "NXD-"

	// noMachineVersion is the version that Hordwise gives, in both parts. It is a real one, as either
	// side may refuse a version that is too old for it.
	noMachineVersion = "10.3.10"
)

// StartsNoMachine says whether what a client sent first is NoMachine's greeting.
func StartsNoMachine(start []byte) bool { return strings.HasPrefix(string(start), noMachineClient) }

func negotiateNoMachine(conn net.Conn, reader *bufio.Reader) error {
	if _, err := io.WriteString(conn, noMachineClient+noMachineVersion+"\n"); err != nil {
		return err
	}
	line, err := readLine(reader)
	if err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	if !strings.HasPrefix(line, noMachineServer) {
		return fmt.Errorf("the server answered %q, which is not a NoMachine greeting", line)
	}
	return nil
}

// acceptNoMachine waits for the client's version and answers with one.
func acceptNoMachine(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	line, err := hear(reader, a)
	if err != nil {
		return err
	}
	if !StartsNoMachine([]byte(line)) {
		return errNoTLSRequest
	}
	answer := noMachineServer + noMachineVersion
	a.server(answer)
	_, err = io.WriteString(conn, answer+"\n")
	return err
}
