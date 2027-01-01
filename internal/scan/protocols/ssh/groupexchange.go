package ssh

// This file measures the group of "diffie-hellman-group-exchange" (RFC 4419).
//
// With the other Diffie-Hellman methods the name says how large the group is. With these
// the client asks for a size, and the server answers with a group of its own choosing. A
// server may have a small, weak one, which nothing in its list of algorithms shows.
//
// The client's request has three sizes: the smallest it accepts, the one it prefers and
// the largest. We accept 1024 bits and up and prefer 1024, to which a server
// answers with the smallest group it has. Nothing needs to be computed: the group comes
// unencrypted, before any key, and we hang up once we have it.
//
// Some servers have no list of groups, and go by the largest size accepted instead. They
// answer that request with their largest group. If the answer is over 2048 bits,
// each smaller size is therefore asked for by itself.

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/util/connect"
)

// The SSH message numbers used here (RFC 4253 and RFC 4419).
const (
	messageDisconnect   = 1
	messageIgnore       = 2
	messageDebug        = 4
	messageGroup        = 31
	messageGroupRequest = 34
)

// The sizes asked for, in bits. RFC 4419 has 1024 to 8192.
const (
	smallestGroup = 1024
	soundGroup    = 2048 // the smallest that is not weak
	largestGroup  = 8192
)

// errGroupRefused is that the server has no group of the size asked for.
var errGroupRefused = errors.New("the server has no group of that size")

// measureGroup finds the smallest group the server gives for a group exchange method, in
// bits.
func (s *Scanner) measureGroup(method string) (int, error) {
	smallest, err := s.askForGroup(method, smallestGroup, largestGroup)
	if err != nil {
		return 0, err
	}
	if smallest <= soundGroup {
		return smallest, nil // it was asked for the smallest it has
	}
	for _, size := range []int{1024, 2048, 3072} {
		if size >= smallest {
			break
		}
		bits, err := s.askForGroup(method, size, size)
		if errors.Is(err, errGroupRefused) {
			continue
		}
		if err != nil {
			return 0, err // it may have a smaller one, so nothing is claimed
		}
		return min(bits, smallest), nil
	}
	return smallest, nil
}

// askForGroup connects, and asks for a group of at least the smallest size, which is also
// the one preferred, and at most the largest. It returns the size of the group given.
func (s *Scanner) askForGroup(method string, smallest, largest int) (int, error) {
	conn, err := connect.Dial(s.Via, "tcp", s.Address, s.Timeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(s.Timeout)); err != nil {
		return 0, err
	}
	if _, err := conn.Write([]byte(clientBanner)); err != nil {
		return 0, err
	}
	reader := bufio.NewReader(conn)
	if _, err := readBanner(reader); err != nil {
		return 0, err
	}
	payload, err := readPacket(reader)
	if err != nil {
		return 0, err
	}
	server, err := parseKexInit(payload)
	if err != nil {
		return 0, err
	}

	// Our own list is the server's, with this one method, so that the two always agree.
	offer := *server
	offer.KeyExchangeAlgorithms = []string{method}
	request := []byte{messageGroupRequest}
	for _, size := range []int{smallest, smallest, largest} {
		request = binary.BigEndian.AppendUint32(request, uint32(size))
	}
	if _, err := conn.Write(append(writePacket(writeKexInit(&offer)), writePacket(request)...)); err != nil {
		return 0, err
	}
	return readGroup(reader)
}

// readGroup reads the server's answer to a request for a group.
func readGroup(reader *bufio.Reader) (int, error) {
	// A server may send a few other messages first, such as one to ignore.
	for range 10 {
		payload, err := readPacket(reader)
		if dropped(err) {
			return 0, errGroupRefused // it read our request, and hung up on it
		}
		if err != nil {
			return 0, err
		}
		if len(payload) == 0 {
			return 0, errors.New("the server sent an empty message")
		}
		switch payload[0] {
		case messageIgnore, messageDebug:
			continue
		case messageDisconnect:
			return 0, errGroupRefused
		case messageGroup:
			return groupBits(payload[1:])
		}
		return 0, fmt.Errorf("the server answered with message %d instead of a group", payload[0])
	}
	return 0, errors.New("the server sent no group")
}

// groupBits is the size of the group in the server's answer: the length of its prime,
// which comes first, as a 4-byte length and the number.
func groupBits(answer []byte) (int, error) {
	if len(answer) < 4 {
		return 0, errors.New("the server's group is cut short")
	}
	length := uint64(binary.BigEndian.Uint32(answer))
	if length > uint64(len(answer)-4) {
		return 0, errors.New("the server's group is cut short")
	}
	prime := answer[4 : 4+length]
	if len(prime) == 0 || prime[0]&0x80 != 0 { // SSH writes a negative number so
		return 0, errors.New("the server's group is not a number that can be one")
	}
	bits := new(big.Int).SetBytes(prime).BitLen()
	if bits == 0 {
		return 0, errors.New("the server's group is not a number that can be one")
	}
	return bits, nil
}

// writeKexInit is a KEXINIT message with these lists (see parseKexInit for the layout).
func writeKexInit(kex *kexInit) []byte {
	payload := make([]byte, 17, 1024)
	payload[0] = messageKexInit
	_, _ = rand.Read(payload[1:]) // it never fails (see crypto/rand)
	for _, list := range [][]string{
		kex.KeyExchangeAlgorithms, kex.HostKeyAlgorithms,
		kex.EncryptionClientToServer, kex.EncryptionServerToClient,
		kex.MACClientToServer, kex.MACServerToClient,
		kex.CompressionClientToServer, kex.CompressionServerToClient,
		nil, nil, // the languages
	} {
		names := strings.Join(list, ",")
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(names)))
		payload = append(payload, names...)
	}
	return append(payload, 0, 0, 0, 0, 0) // no guess follows, and four bytes kept for later use
}

// writePacket wraps a payload as SSH sends it unencrypted (see readPacket for the layout).
// The whole must be a multiple of 8 bytes, with at least 4 of padding.
func writePacket(payload []byte) []byte {
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	packet = append(packet, byte(padding))
	packet = append(packet, payload...)
	return append(packet, make([]byte, padding)...)
}

// describeGroups measures the server's group, if it has a group exchange method, and puts the
// size in the report. The methods differ only in their hash, and share their groups, so one is
// asked about.
func (s *Scanner) describeGroups(report *sshreport.Report) {
	first := slices.IndexFunc(report.KeyEstablishment, func(method sshreport.AlgorithmReport) bool { return sshreport.IsGroupExchange(method.Name) })
	if first < 0 {
		return
	}
	// A server that has stopped answering, or is turning us away, is left alone.
	bits, err := 0, errors.New("the server stopped answering, or dropped earlier connections")
	if !s.turnedAway {
		bits, err = s.measureGroup(report.KeyEstablishment[first].Name)
	}
	if err != nil {
		report.Notes = append(report.Notes, sshreport.GroupNotMeasured+" ("+err.Error()+"). A small, weak group would not show in this report.")
		return
	}
	report.SetGroup(bits, tlsreport.FFDHPrimitive(bits))
}
