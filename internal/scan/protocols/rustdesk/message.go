package rustdesk

// This file reads and writes RustDesk's messages, as its own source has them (hbb_common, version
// 1.5.5). Each is a length, and then a message of Protocol Buffers.
//
// The length takes one to four bytes, little-endian. Its lowest two bits say how many more bytes
// there are after the first, and the rest is the number.

import (
	"encoding/binary"
	"errors"
	"io"
)

// maxMessage is far more than either message that a scan reads.
const maxMessage = 4096

// The messages, by the number of the field that holds each.
const (
	// fieldHash is the first message of a computer to whoever connects: a salt and a challenge, with
	// which the password is to be hashed.
	fieldHash = 9
	// fieldNATAnswer is a server's answer to natTest.
	fieldNATAnswer = 21
)

// natTest asks a server which port the connection seems to come from: field 20 (TestNatRequest), empty.
// A RustDesk program sends the same to learn about its network, and it changes nothing at the server.
var natTest = []byte{3 << 2, 0xa2, 0x01, 0x00}

var errNotRustDesk = errors.New("the service did not answer as RustDesk does")

// readMessage reads one message, without its length.
func readMessage(in io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(in, header[:1]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(in, header[1:1+header[0]&3]); err != nil {
		return nil, err
	}
	length := binary.LittleEndian.Uint32(header[:]) >> 2
	if length == 0 || length > maxMessage {
		return nil, errNotRustDesk
	}
	message := make([]byte, length)
	_, err := io.ReadFull(in, message)
	return message, err
}

// field reads the first field of a message, if it holds bytes (wire type 2), and what follows it.
func field(message []byte) (number uint64, value, rest []byte, ok bool) {
	tag, n := binary.Uvarint(message)
	if n <= 0 || tag&7 != 2 {
		return 0, nil, nil, false
	}
	message = message[n:]
	length, n := binary.Uvarint(message)
	if n <= 0 || length > uint64(len(message)-n) {
		return 0, nil, nil, false
	}
	message = message[n:]
	return tag >> 3, message[:length], message[length:], true
}

// isHash says whether a message is a computer's first one. Both the salt (field 1) and the challenge
// (field 2) have to be there, as few bytes tell it from another protocol's greeting.
func isHash(message []byte) bool {
	number, body, rest, ok := field(message)
	if !ok || number != fieldHash || len(rest) > 0 {
		return false
	}
	salt, value, body, ok := field(body)
	if !ok || salt != 1 || len(value) == 0 {
		return false
	}
	challenge, value, _, ok := field(body)
	return ok && challenge == 2 && len(value) > 0
}

// isNATAnswer says whether a message is a server's answer to natTest.
func isNATAnswer(message []byte) bool {
	number, _, rest, ok := field(message)
	return ok && number == fieldNATAnswer && len(rest) == 0
}
