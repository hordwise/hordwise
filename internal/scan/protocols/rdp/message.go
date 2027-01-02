package rdp

// The messages of Microsoft's [MS-RDPBCGR] that a scan needs, up to the server's choice of
// encryption (sections 2.2.1.1 to 2.2.1.4). Nobody has logged in by then.

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
)

// The ways of encrypting, as the messages number them (one bit each). 0 is no encryption.
const (
	rc4With40  = 0x01
	rc4With128 = 0x02
	rc4With56  = 0x08
	tripleDES  = 0x10
)

// The kinds of answer to a connection request.
const (
	chose   = 2
	refused = 3
)

// maxAnswer is far more than any answer that is read: a server's certificates are the longest part.
const maxAnswer = 32 << 10

var errNotRDP = errors.New("it was not a Remote Desktop message")

// packet puts the header of every message (TPKT, RFC 1006) before it: version 3, and the length.
func packet(body []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{3, 0}, uint16(len(body)+4)), body...)
}

// readPacket reads one message, without that header.
func readPacket(from io.Reader) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(from, header); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header[2:]))
	if header[0] != 3 || length < 4 || length > maxAnswer {
		return nil, errNotRDP
	}
	body := make([]byte, length-4)
	_, err := io.ReadFull(from, body)
	return body, err
}

// connectionRequest asks for a connection with Remote Desktop's own encryption and nothing else.
var connectionRequest = packet([]byte{
	14, 0xe0, 0, 0, 0, 0, 0, // X.224 connection request, with the length of what follows
	1, 0, 8, 0, // a negotiation request of 8 bytes
	0, 0, 0, 0, // the kinds of security offered besides: none
})

// readConfirm says whether the server goes on with its own encryption.
func readConfirm(body []byte) (accepted bool, err error) {
	if len(body) < 7 || body[1]&0xf0 != 0xd0 { // X.224 connection confirm
		return false, errNotRDP
	}
	if len(body) < 15 {
		return true, nil // an old server, which knows nothing else
	}
	switch body[7] {
	case chose:
		return binary.LittleEndian.Uint32(body[11:]) == 0, nil
	case refused:
		return false, nil
	}
	return false, errNotRDP
}

// clientSettings is the client's first message after that (MCS Connect Initial), which offers
// these ways of encrypting. The rest of it describes an ordinary client.
func clientSettings(methods uint32) []byte {
	le := binary.LittleEndian
	core := le.AppendUint32(nil, 0x00080004) // RDP 5
	core = le.AppendUint16(core, 1024)       // the size of the screen
	core = le.AppendUint16(core, 768)
	core = le.AppendUint16(core, 0xca01) // 8 bits per pixel
	core = le.AppendUint16(core, 0xaa03)
	core = le.AppendUint32(core, 0x409) // a US keyboard
	core = le.AppendUint32(core, 2600)  // the client's build
	core = append(core, make([]byte, 32)...)
	core = le.AppendUint32(core, 4) // an ordinary keyboard, with 12 function keys
	core = le.AppendUint32(core, 0)
	core = le.AppendUint32(core, 12)
	core = append(core, make([]byte, 64)...)
	core = le.AppendUint16(core, 0xca01)
	core = le.AppendUint16(core, 1)
	core = le.AppendUint32(core, 0)
	core = le.AppendUint16(core, 24) // 24 bits per pixel
	core = le.AppendUint16(core, 7)
	core = le.AppendUint16(core, 1)
	core = append(core, make([]byte, 66)...)
	core = le.AppendUint32(core, 0) // the kind of security chosen: its own
	security := le.AppendUint32(nil, methods)
	security = le.AppendUint32(security, 0)
	settings := append(block(0xc001, core), block(0xc002, security)...)

	// GCC Conference Create Request (T.124), in packed encoding.
	conference := append([]byte("\x00\x08\x00\x10\x00\x01\xc0\x00Duca"), packedLength(len(settings))...)
	conference = append(conference, settings...)
	data := append([]byte("\x00\x05\x00\x14\x7c\x00\x01"), packedLength(len(conference))...)
	data = append(data, conference...)

	// MCS Connect Initial (T.125), whose three lists are what is wanted, the least and the most.
	initial := []byte{4, 1, 1, 4, 1, 1, 1, 1, 0xff}
	for _, limits := range [][]uint16{{34, 2, 0, 1, 0, 1, 0x7fff, 2}, {1, 1, 1, 1, 0, 1, 1056, 2}, {0x7fff, 0x7fff, 0x7fff, 1, 0, 1, 0x7fff, 2}} {
		list := []byte{}
		for _, limit := range limits {
			list = append(list, 2, 2, byte(limit>>8), byte(limit))
		}
		initial = append(initial, tagged([]byte{0x30}, list)...)
	}
	initial = append(initial, tagged([]byte{4}, data)...)
	return packet(append([]byte{2, 0xf0, 0x80}, tagged([]byte{0x7f, 0x65}, initial)...))
}

// block is a part of the settings: its kind, its length with these four bytes, and what it holds.
func block(kind uint16, data []byte) []byte {
	head := binary.LittleEndian.AppendUint16(nil, kind)
	return append(binary.LittleEndian.AppendUint16(head, uint16(len(data)+4)), data...)
}

// packedLength is a length in two bytes, with the bit that says so.
func packedLength(length int) []byte {
	return binary.BigEndian.AppendUint16(nil, uint16(length)|0x8000)
}

// tagged is a value in the encoding of ASN.1 BER, always with a length of two bytes.
func tagged(tag, data []byte) []byte {
	return append(append(append(tag, 0x82), byte(len(data)>>8), byte(len(data))), data...)
}

// choice is what the server answers: the way of encrypting, and the size of its RSA key (0 if it
// has none, or it was not understood).
type choice struct {
	method  uint32
	keyBits int
}

// readChoice finds the server's security settings in its answer (MCS Connect Response).
func readChoice(body []byte) (choice, error) {
	// The server's settings follow this name and their own length, in one byte or two.
	_, settings, found := bytes.Cut(body, []byte("McDn"))
	if !found || len(settings) < 2 {
		return choice{}, errNotRDP
	}
	if settings[0]&0x80 != 0 {
		settings = settings[1:]
	}
	settings = settings[1:]
	le := binary.LittleEndian
	for len(settings) >= 4 {
		kind, length := le.Uint16(settings), int(le.Uint16(settings[2:]))
		if length < 4 || length > len(settings) {
			break
		}
		if kind == 0x0c02 && length >= 12 { // the security settings
			security := settings[4:length]
			return choice{method: le.Uint32(security), keyBits: keyBits(security[8:])}, nil
		}
		settings = settings[length:]
	}
	return choice{}, errNotRDP
}

// keyBits reads the size of the server's RSA key from the end of its security settings: two
// lengths, a random number and the certificate.
func keyBits(data []byte) int {
	le := binary.LittleEndian
	if len(data) < 8 {
		return 0
	}
	random, size := uint64(le.Uint32(data)), uint64(le.Uint32(data[4:]))
	if 8+random+size > uint64(len(data)) || size < 8 {
		return 0
	}
	certificate := data[8+random : 8+random+size]
	if le.Uint32(certificate)&0x7fffffff == 1 {
		// A certificate in a form of Microsoft's own. The key starts with "RSA1", its length in
		// bytes, and its size in bits.
		_, key, found := bytes.Cut(certificate, []byte("RSA1"))
		if !found || len(key) < 8 {
			return 0
		}
		return sensible(le.Uint32(key[4:]))
	}
	// A chain of X.509 certificates, each after its length. The server's own is the last.
	bits, chain := 0, certificate[8:]
	for len(chain) >= 4 {
		length := uint64(le.Uint32(chain))
		if length > uint64(len(chain)-4) {
			break
		}
		if parsed, err := x509.ParseCertificate(chain[4 : 4+length]); err == nil {
			if key, ok := parsed.PublicKey.(*rsa.PublicKey); ok {
				bits = key.N.BitLen()
			}
		}
		chain = chain[4+length:]
	}
	return bits
}

// sensible is a size of key, or 0 for a number that cannot be one.
func sensible(bits uint32) int {
	if bits > 1<<16 {
		return 0
	}
	return int(bits)
}
