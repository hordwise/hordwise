package xmltext

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

// TestNewDecoder reads one document in the encodings programs write.
func TestNewDecoder(t *testing.T) {
	document := func(encoding, name string) string {
		return `<?xml version="1.0" encoding="` + encoding + `"?><a name="` + name + `">x</a>`
	}
	utf16LE := func(encoding string) string {
		data := []byte{0xFF, 0xFE}
		for _, unit := range utf16.Encode([]rune(document(encoding, "café"))) {
			data = binary.LittleEndian.AppendUint16(data, unit)
		}
		return string(data)
	}
	for _, test := range []struct{ name, text, want string }{
		{"UTF-8", document("UTF-8", "café"), "café"},
		{"with a mark", "\ufeff" + document("utf-8", "café"), "café"},
		{"UTF-16", utf16LE("utf-16"), "café"},
		{"ISO-8859-1", document("ISO-8859-1", "caf\xe9"), "café"},
		{"UTF-16 called UNICODE", utf16LE("UNICODE"), "café"},
		{"US-ASCII", document("us-ascii", "plain"), "plain"},
		{"no encoding", `<a name="plain"/>`, "plain"},
	} {
		var got struct {
			Name string `xml:"name,attr"`
		}
		if err := NewDecoder(strings.NewReader(test.text)).Decode(&got); err != nil || got.Name != test.want {
			t.Errorf("%s: %q, %v", test.name, got.Name, err)
		}
	}
}
