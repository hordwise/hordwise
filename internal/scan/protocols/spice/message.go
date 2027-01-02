package spice

// This file is the first message of each side, from the SPICE protocol's own description
// (spice-space.org) and QEMU's answers. Numbers are little-endian.

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	magic        = "REDQ"
	headerLength = 16 // the magic, the version's two numbers, and the length of the rest

	// keyLength is the room for the server's public key, which a key of 1024 bits fills.
	keyLength = 162
	// The answer's fixed part: an error, the key, and three numbers about the capabilities.
	answerLength = 4 + keyLength + 12

	// maxAnswer is far more than any server sends.
	maxAnswer = 4096
)

// What a server answers to a request for a channel.
const (
	answerOK         = 0
	answerNeedsTLS   = 5
	answerNeedsPlain = 6 // on the TLS port, for a channel that must do without
)

// Bits of the first word of capabilities: the ways to log in.
const (
	canSelectLogin = 1 << 0 // the client is to choose one
	canPassword    = 1 << 1
	canSASL        = 1 << 2
)

// errNotSPICE is an answer that is not SPICE's.
var errNotSPICE = errors.New("the server did not answer in SPICE")

// errTLS is a server that sent a TLS alert: it waits for TLS.
var errTLS = errors.New("the server speaks TLS")

// request asks for a channel, which is all that a scan ever sends. What the client can do is said to
// be all three ways of logging in, and so that the server names its own.
func request(channel byte) []byte {
	le := binary.LittleEndian
	body := le.AppendUint32(nil, 0)  // no session to join
	body = append(body, channel, 0)  // the first of its kind
	body = le.AppendUint32(body, 1)  // one word of capabilities of any client,
	body = le.AppendUint32(body, 0)  // none of this channel's,
	body = le.AppendUint32(body, 18) // which start after these 18 bytes
	body = le.AppendUint32(body, canSelectLogin|canPassword|canSASL)
	message := append([]byte(magic), 2, 0, 0, 0, 2, 0, 0, 0) // version 2.2
	return append(le.AppendUint32(message, uint32(len(body))), body...)
}

// answer is what a server said about a channel.
type answer struct {
	version string
	code    uint32
	keyBits int // 0 if there was no key that could be read
	// capabilities is the first word of those that are not the channel's own.
	capabilities uint32
}

// readAnswer reads the server's message.
func readAnswer(in io.Reader) (answer, error) {
	header := make([]byte, headerLength)
	n, err := io.ReadFull(in, header)
	if n >= 2 && header[0] == 0x15 && header[1] == 3 {
		return answer{}, errTLS
	}
	if n >= len(magic) && !bytes.HasPrefix(header, []byte(magic)) {
		return answer{}, errNotSPICE
	}
	if err != nil {
		return answer{}, err
	}
	le := binary.LittleEndian
	length := le.Uint32(header[12:])
	if length < 4 || length > maxAnswer {
		return answer{}, errNotSPICE
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(in, body); err != nil {
		return answer{}, err
	}
	read := answer{version: fmt.Sprintf("%d.%d", le.Uint32(header[4:]), le.Uint32(header[8:])), code: le.Uint32(body)}
	if length < answerLength {
		return read, nil
	}
	read.keyBits = keyBits(body[4 : 4+keyLength])
	words, offset := le.Uint32(body[4+keyLength:]), le.Uint32(body[answerLength-4:])
	if words > 0 && offset >= answerLength && offset <= length-4 {
		read.capabilities = le.Uint32(body[offset:])
	}
	return read, nil
}

// keyBits is the size of the server's key, or 0 if there is none: a server that needs no key fills its
// place with zeros. The key may be shorter than its place.
func keyBits(der []byte) int {
	if len(der) >= 4 && der[0] == 0x30 && der[1] == 0x81 {
		der = der[:min(len(der), 3+int(der[2]))]
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return 0
	}
	if rsaKey, ok := key.(*rsa.PublicKey); ok {
		return rsaKey.N.BitLen()
	}
	return 0
}
