package ssh

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/sshreport"
)

const exchangeMethods = "curve25519-sha256,diffie-hellman-group-exchange-sha256,diffie-hellman-group-exchange-sha1"

// groupMessage is a server's answer with a group of this many bits.
func groupMessage(bits int) []byte {
	prime := new(big.Int).SetBit(big.NewInt(1), bits-1, 1).Bytes()
	if prime[0]&0x80 != 0 {
		prime = append([]byte{0}, prime...) // SSH's way to write a positive number
	}
	message := binary.BigEndian.AppendUint32([]byte{messageGroup}, uint32(len(prime)))
	return append(append(message, prime...), 0, 0, 0, 1, 2)
}

// startGroupServer starts a server that answers each request for a group with what
// answer returns (nothing: it hangs up). It returns the address, and the requests so far.
func startGroupServer(t *testing.T, answer func(smallest, wanted, largest int) [][]byte) (string, func() [][3]int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	requests := make(chan [3]int, 20)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = conn.Write([]byte(hello(exchangeMethods, "")))
				reader := bufio.NewReader(conn)
				if _, err := readBanner(reader); err != nil {
					return
				}
				payload, err := readPacket(reader)
				if err != nil {
					return // the first connection, which only reads the lists
				}
				client, err := parseKexInit(payload)
				if err != nil || len(payload) < 62 || !slices.Equal(client.KeyExchangeAlgorithms, []string{"diffie-hellman-group-exchange-sha256"}) || client.EncryptionClientToServer[0] != "aes128-ctr" {
					t.Errorf("the client's lists: %+v, %v", client, err)
				}
				request, err := readPacket(reader)
				if err != nil || len(request) != 13 || request[0] != messageGroupRequest {
					t.Errorf("the request: % x, %v", request, err)
					return
				}
				size := func(at int) int { return int(binary.BigEndian.Uint32(request[at:])) }
				requests <- [3]int{size(1), size(5), size(9)}
				for _, message := range answer(size(1), size(5), size(9)) {
					_, _ = conn.Write(writePacket(message))
				}
			}()
		}
	}()
	return listener.Addr().String(), func() [][3]int {
		all := [][3]int{}
		for len(requests) > 0 {
			all = append(all, <-requests)
		}
		return all
	}
}

// TestGroupMeasured: the smallest group of each kind of server is found, with as few
// connections as that kind allows.
func TestGroupMeasured(t *testing.T) {
	refusal := [][]byte{{messageDisconnect, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0}}
	// withList has a list of groups, and gives the smallest that is large enough.
	withList := func(floor int, sizes ...int) func(int, int, int) [][]byte {
		return func(smallest, wanted, largest int) [][]byte {
			smallest, wanted = max(smallest, floor), max(wanted, floor)
			for _, size := range sizes {
				if size >= wanted && size >= smallest && size <= largest {
					return [][]byte{{messageIgnore, 0, 0, 0, 0}, groupMessage(size)}
				}
			}
			return refusal
		}
	}
	// byLargest has no list, and goes by the largest size the client accepts.
	byLargest := func(sizes ...int) func(int, int, int) [][]byte {
		return func(_, _, largest int) [][]byte {
			for _, size := range slices.Backward(sizes) {
				if size <= largest {
					return [][]byte{groupMessage(size)}
				}
			}
			return nil // it hangs up
		}
	}
	for _, c := range []struct {
		name        string
		answer      func(int, int, int) [][]byte
		bits        int
		primitive   string
		connections int
	}{
		{"a weak group", withList(0, 1024, 2048), 1024, "FFDH-1024", 1},
		{"OpenSSH with its list", withList(2048, 2048, 3072, 4096), 2048, "FFDH-2048", 1},
		{"a prime one bit short", withList(0, 2047, 4096), 2047, "FFDH-1536", 1},
		{"large groups only", withList(0, 4096, 8192), 4096, "FFDH-4096", 4},
		{"a list from 3072", withList(0, 3072, 8192), 3072, "FFDH-3072", 3},
		{"no list, three sizes", byLargest(2048, 4096, 8192), 2048, "FFDH-2048", 3},
		{"no list, and a weak group", byLargest(1024, 8192), 1024, "FFDH-1024", 2},
		{"one group, whatever is asked", func(int, int, int) [][]byte { return [][]byte{groupMessage(4096)} }, 4096, "FFDH-4096", 2},
	} {
		address, requests := startGroupServer(t, c.answer)
		report := (&Scanner{Address: address, Timeout: 5 * time.Second}).Scan()
		made := requests()
		if int(report.GroupExchangeBits) != c.bits || len(made) != c.connections || made[0] != [3]int{1024, 1024, 8192} || len(report.Notes)+len(report.Problems) != 0 {
			t.Errorf("%s: %d bits, requests %v, notes %q, problems %q", c.name, report.GroupExchangeBits, made, report.Notes, report.Problems)
		}
		for i, hash := range []string{"", "SHA-256", "SHA-1"} {
			if method := report.KeyEstablishment[i]; i > 0 && (!slices.Equal(method.Primitives, []string{c.primitive, hash}) || !strings.HasSuffix(method.Description, "-bit group or larger, chosen by the server")) {
				t.Errorf("%s: %+v", c.name, method)
			}
		}
	}
	// The measured size is the report's own, and not the next one's.
	if got := sshreport.KeyEstablishmentPrimitives("diffie-hellman-group-exchange-sha256"); got[0] != "FFDH-server-chosen" {
		t.Errorf("the table was changed: %v", got)
	}
}

// TestGroupNotMeasured: without an answer that can be read, the report claims no size, and
// says why. That does not make the scan incomplete.
func TestGroupNotMeasured(t *testing.T) {
	for want, answer := range map[string]func(int, int, int) [][]byte{
		"no group of that size": func(int, int, int) [][]byte { return nil },
		"message 99":            func(int, int, int) [][]byte { return [][]byte{{99}} },
		"cut short":             func(int, int, int) [][]byte { return [][]byte{{messageGroup, 0, 0, 1, 0, 5}} },
		"empty message":         func(int, int, int) [][]byte { return [][]byte{{}} },
		"sent no group":         func(int, int, int) [][]byte { return slices.Repeat([][]byte{{messageDebug}}, 12) },
		"not a number":          func(int, int, int) [][]byte { return [][]byte{{messageGroup, 0, 0, 0, 1, 0x80}} },
		"message 98 instead of a": func(_, _, largest int) [][]byte { // only once a smaller one is asked for
			if largest == largestGroup {
				return [][]byte{groupMessage(8192)}
			}
			return [][]byte{{98}}
		},
	} {
		address, _ := startGroupServer(t, answer)
		report := (&Scanner{Address: address, Timeout: 5 * time.Second}).Scan()
		if len(report.Notes) != 1 || !strings.Contains(report.Notes[0], want) || report.GroupExchangeBits != 0 || len(report.Problems)+len(report.Incomplete) != 0 {
			t.Errorf("%s: %d bits, notes %q, problems %q, incomplete %v", want, report.GroupExchangeBits, report.Notes, report.Problems, report.Incomplete)
		}
		if method := report.KeyEstablishment[1]; method.Primitives[0] != "FFDH-server-chosen" || method.Description != "group size chosen by the server" {
			t.Errorf("%s: %+v", want, method)
		}
	}
}

// TestWritePacket: what we write can be read back, and has the size SSH wants.
func TestWritePacket(t *testing.T) {
	for length := range 40 {
		payload := bytes.Repeat([]byte{7}, length)
		packet := writePacket(payload)
		got, err := readPacket(bufio.NewReader(bytes.NewReader(packet)))
		if err != nil || !bytes.Equal(got, payload) || len(packet)%8 != 0 || packet[4] < 4 {
			t.Errorf("%d bytes: packet % x, read back % x, %v", length, packet, got, err)
		}
	}
}

// FuzzGroup checks the reading of a server's answer to a request for a group.
func FuzzGroup(f *testing.F) {
	f.Add(writePacket(groupMessage(2048)))
	f.Add(append(writePacket([]byte{messageIgnore}), writePacket([]byte{messageDisconnect})...))
	f.Fuzz(func(t *testing.T, answer []byte) {
		if bits, err := readGroup(bufio.NewReader(bytes.NewReader(answer))); (err == nil) != (bits > 0) {
			t.Errorf("%d bits, %v", bits, err)
		}
	})
}
