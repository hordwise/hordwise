package smb

// This file writes and reads the one exchange that a scan needs, SMB's opening messages: NEGOTIATE
// of SMB 2 and 3 (MS-SMB2, 2.2.3 and 2.2.4), and that of SMB 1 (MS-CIFS, 2.2.4.52). Numbers are
// little-endian, but for the length in front of each message.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The versions' numbers ("dialects").
const (
	smb202 uint16 = 0x0202
	smb210 uint16 = 0x0210
	smb300 uint16 = 0x0300
	smb302 uint16 = 0x0302
	smb311 uint16 = 0x0311
)

// The "negotiate contexts" of SMB 3.1.1 that a scan uses. Each has a list of numbers.
const (
	contextPreauth    uint16 = 1 // a hash of the opening messages. It must be there
	contextEncryption uint16 = 2
	contextSigning    uint16 = 8

	sha512 uint16 = 1 // the only hash there is for contextPreauth
)

const (
	headerLength  = 64 // of SMB 2 and 3
	requestLength = 36 // of NEGOTIATE, without its lists
	replyLength   = 64 // of its reply, likewise

	// largestReply is far more than a server has to say here.
	largestReply = 64 * 1024

	capabilityEncryption = 0x40

	// statusNotSupported is how a server refuses every version offered.
	statusNotSupported = 0xC00000BB
)

var (
	magic1 = []byte("\xffSMB")
	magic2 = []byte("\xfeSMB")
)

// offer is what one opening message of SMB 2 and 3 asks for. The ciphers and the signing
// algorithms are sent only with SMB 3.1.1, which is the first to have a choice.
type offer struct {
	versions []uint16
	ciphers  []uint16
	signing  []uint16
}

// answer is what the server chose.
type answer struct {
	version    uint16
	canEncrypt bool // SMB 3.0 and 3.0.2, which have one cipher

	// The cipher and the signing algorithm of SMB 3.1.1, and whether the server named one.
	cipher, signing       uint16
	hasCipher, hasSigning bool
}

// statusError is a server's refusal, by its number (MS-ERREF).
type statusError uint32

func (e statusError) Error() string {
	return fmt.Sprintf("the server answered with error 0x%08X", uint32(e))
}

// errNotSMB is an answer in some other protocol.
var errNotSMB = errors.New("the answer is not an SMB message")

// errCutShort is an answer whose own lengths do not fit in it.
var errCutShort = errors.New("the server's SMB message is not complete")

// message writes the offer.
func (o offer) message() []byte {
	le := binary.LittleEndian
	header := make([]byte, headerLength)
	copy(header, magic2)
	le.PutUint16(header[4:], headerLength)
	le.PutUint16(header[14:], 1) // credits asked for. The command, NEGOTIATE, is 0

	body := make([]byte, requestLength)
	le.PutUint16(body[0:], requestLength)
	le.PutUint16(body[2:], uint16(len(o.versions)))
	le.PutUint16(body[4:], 1) // signing is possible
	highest := uint16(0)
	for _, version := range o.versions {
		highest = max(highest, version)
		body = le.AppendUint16(body, version)
	}
	if highest >= smb300 {
		le.PutUint32(body[8:], capabilityEncryption)
	}
	_, _ = rand.Read(body[12:28]) // the client's made-up name. Read never fails

	if highest < smb311 {
		return append(header, body...)
	}
	for (headerLength+len(body))%8 != 0 {
		body = append(body, 0)
	}
	le.PutUint32(body[28:], uint32(headerLength+len(body))) // where the contexts start
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	preauth := le.AppendUint16(le.AppendUint16(le.AppendUint16(nil, 1), uint16(len(salt))), sha512)
	contexts := [][]byte{context(contextPreauth, append(preauth, salt...))}
	if len(o.ciphers) > 0 {
		contexts = append(contexts, context(contextEncryption, list(o.ciphers)))
	}
	if len(o.signing) > 0 {
		contexts = append(contexts, context(contextSigning, list(o.signing)))
	}
	le.PutUint16(body[32:], uint16(len(contexts)))
	for i, c := range contexts {
		body = append(body, c...)
		for i < len(contexts)-1 && len(body)%8 != (-headerLength%8+8)%8 {
			body = append(body, 0) // each but the last is filled up to a multiple of 8
		}
	}
	return append(header, body...)
}

// list writes numbers after how many there are.
func list(numbers []uint16) []byte {
	data := binary.LittleEndian.AppendUint16(nil, uint16(len(numbers)))
	for _, n := range numbers {
		data = binary.LittleEndian.AppendUint16(data, n)
	}
	return data
}

// context writes one context: its kind, its length, four unused bytes and its data.
func context(kind uint16, data []byte) []byte {
	head := make([]byte, 8)
	binary.LittleEndian.PutUint16(head[0:], kind)
	binary.LittleEndian.PutUint16(head[2:], uint16(len(data)))
	return append(head, data...)
}

// readAnswer reads the server's reply to an offer.
func readAnswer(reply []byte) (answer, error) {
	le := binary.LittleEndian
	if !bytes.HasPrefix(reply, magic2) {
		return answer{}, errNotSMB
	}
	if len(reply) < headerLength {
		return answer{}, errCutShort
	}
	if status := le.Uint32(reply[8:]); status != 0 {
		return answer{}, statusError(status)
	}
	if len(reply) < headerLength+replyLength {
		return answer{}, errCutShort
	}
	body := reply[headerLength:]
	found := answer{version: le.Uint16(body[4:])}
	if found.version != smb311 {
		found.canEncrypt = found.version >= smb300 && le.Uint32(body[24:])&capabilityEncryption != 0
		return found, nil
	}

	count, at := int(le.Uint16(body[6:])), int(le.Uint32(body[60:]))
	for range count {
		if at < headerLength || at > len(reply)-8 {
			return answer{}, errCutShort
		}
		kind, length := le.Uint16(reply[at:]), int(le.Uint16(reply[at+2:]))
		data := reply[at+8:]
		if length > len(data) {
			return answer{}, errCutShort
		}
		data = data[:length]
		// The server's list has the one that it chose.
		if (kind == contextEncryption || kind == contextSigning) && len(data) >= 4 && le.Uint16(data) > 0 {
			chosen := le.Uint16(data[2:])
			if kind == contextEncryption {
				found.cipher, found.hasCipher = chosen, chosen != 0 // 0 is none of them
			} else {
				found.signing, found.hasSigning = chosen, true
			}
		}
		at += 8 + (length+7)/8*8
	}
	return found, nil
}

// message1 is SMB 1's opening message, which offers its last version alone.
func message1() []byte {
	message := make([]byte, 32)
	copy(message, magic1)
	message[4] = 0x72                                   // the command, NEGOTIATE
	message[9] = 0x18                                   // flags: paths as Windows writes them
	binary.LittleEndian.PutUint16(message[10:], 0xC801) // flags: Unicode, error numbers as Windows has them, long names
	const version = "\x02NT LM 0.12\x00"                // 2 is for "a version's name follows"
	message = append(message, 0, byte(len(version)), 0) // no parameters, and the length of the data
	return append(message, version...)
}

// readAnswer1 says whether the server accepted SMB 1.
func readAnswer1(reply []byte) (bool, error) {
	if !bytes.HasPrefix(reply, magic1) {
		if bytes.HasPrefix(reply, magic2) {
			return false, nil // it answers in a later version only
		}
		return false, errNotSMB
	}
	// After the header: how many pairs of bytes follow, then which version was chosen, by its
	// place in the list. 0xFFFF is none of them.
	if len(reply) < 35 {
		return false, nil
	}
	return reply[32] > 0 && binary.LittleEndian.Uint16(reply[33:]) != 0xFFFF, nil
}

// send writes a message with its length in front, and receive reads one.
func send(to io.Writer, message []byte) error {
	_, err := to.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(message))), message...))
	return err
}

func receive(from io.Reader) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(from, head); err != nil {
		return nil, err
	}
	// The first byte is the kind of message, 0 for all that SMB sends.
	length := binary.BigEndian.Uint32(head)
	if head[0] != 0 || length > largestReply {
		return nil, errNotSMB
	}
	reply := make([]byte, length)
	_, err := io.ReadFull(from, reply)
	return reply, err
}
