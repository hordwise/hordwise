package ssh

// This file is the client side of the SSH scanner: it reads what an SSH
// *client* offers when it connects to dernspur in listening mode
// (dernspur listen).
//
// An SSH connection starts the same way in both directions (see
// kexinit.go): each side sends a banner line and then a KEXINIT message
// listing every algorithm it supports, in order of preference. So reading
// a client is the server scan's first step with the roles swapped: send
// our banner, read the client's banner and KEXINIT, and hang up. There are
// no host keys to fetch, because clients do not have any.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/sshreport"
)

// serverBanner is the banner we send to clients. Clients wait for it
// before sending their KEXINIT.
const serverBanner = "SSH-2.0-dernspur\r\n"

// ScanClient sends our banner through writer, then reads the client's
// banner and KEXINIT from reader. Problems are listed in the report rather
// than returned as an error. The caller closes the connection afterwards.
//
// reader and writer are normally the same network connection. reader is
// a bufio.Reader so the caller can first peek at the opening bytes (to
// tell SSH from TLS) without losing them.
func ScanClient(reader *bufio.Reader, writer io.Writer) *sshreport.ClientReport {
	report := &sshreport.ClientReport{
		KeyEstablishment:  []sshreport.AlgorithmReport{},
		HostKeyAlgorithms: []sshreport.AlgorithmReport{},
		ExtensionMarkers:  []sshreport.AlgorithmReport{},
		Encryption:        []sshreport.AlgorithmReport{},
		MAC:               []sshreport.AlgorithmReport{},
		Compression:       []sshreport.AlgorithmReport{},
		Notes:             []string{},
		Problems:          []string{},
	}

	if _, err := writer.Write([]byte(serverBanner)); err != nil {
		report.Problems = append(report.Problems, "could not send our banner: "+err.Error())
		return report
	}

	banner, err := readBanner(reader)
	if err != nil {
		report.Problems = append(report.Problems, bannerProblem(err))
		return report
	}
	report.ClientBanner = banner
	if !strings.HasPrefix(banner, "SSH-2.0-") && !strings.HasPrefix(banner, "SSH-1.99-") {
		report.Problems = append(report.Problems, fmt.Sprintf("the client supports only SSH version 1 (its banner is %q), which Dernspur does not read", banner))
		return report
	}

	payload, err := readPacket(reader)
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
		return report
	}
	kex, err := parseKexInit(payload)
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
		return report
	}
	report.KeyEstablishment, report.HostKeyAlgorithms, report.ExtensionMarkers = describeKexInit(kex)
	report.Encryption, report.MAC, report.Compression = describeSymmetric(kex)
	report.Notes = append(report.Notes,
		"The order may be different for another server, as an SSH client often puts the types of host key that it already knows for a server first.",
		"The client will report a failed connection, as Dernspur ended it after reading the client's list of algorithms.")
	return report
}

// bannerProblem says why a client's banner was not read.
func bannerProblem(err error) string {
	var missing noBanner
	var network net.Error
	switch {
	case !errors.As(err, &missing):
		return err.Error()
	case missing.sentOther:
		return sshreport.ClientSentOthers
	case errors.As(err, &network) && network.Timeout():
		return sshreport.ClientSilent
	}
	return sshreport.ClientClosed
}
