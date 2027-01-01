package certread

import (
	"encoding/binary"
	"strings"
	"testing"
)

// One key with a long name and a thousand certificates that are none.
func TestManyUnreadableCertificates(t *testing.T) {
	alias := strings.Repeat("é", 20_000)
	data := binary.BigEndian.AppendUint32(nil, 0xfeedfeed)
	for _, n := range []uint32{1, 1, 1} { // version 1, one entry, a private key
		data = binary.BigEndian.AppendUint32(data, n)
	}
	data = append(binary.BigEndian.AppendUint16(data, uint16(len(alias))), alias...)
	data = append(data, make([]byte, 8+4)...) // the date, and an empty key
	data = binary.BigEndian.AppendUint32(data, 1000)
	data = append(data, make([]byte, 4*1000)...)
	_, err := readJKS(data)
	if err == nil || len(err.Error()) > 10_000 || !strings.HasPrefix(err.Error(), "1000 certificates could not be read: é") || !strings.HasSuffix(err.Error(), "; and 990 more") {
		t.Errorf("got %.300v", err)
	}
}
