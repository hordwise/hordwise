package bplist

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
)

// build puts a list together from its objects. The first is the outermost.
func build(objects ...string) []byte {
	data, table := []byte(header), []byte{}
	for _, object := range objects {
		table = binary.BigEndian.AppendUint16(table, uint16(len(data)))
		data = append(data, object...)
	}
	start := uint64(len(data))
	data = append(data, table...)
	data = append(data, 0, 0, 0, 0, 0, 0, 2, 1) // numbers of two bytes in the table, objects of one
	data = binary.BigEndian.AppendUint64(data, uint64(len(objects)))
	data = binary.BigEndian.AppendUint64(data, 0)
	return binary.BigEndian.AppendUint64(data, start)
}

func TestDecode(t *testing.T) {
	long := strings.Repeat("x", 300)
	for _, test := range []struct {
		name string
		data []byte
		want any
	}{
		{"text", build("\x53abc"), "abc"},
		{"long text", build("\x5f\x11\x01\x2c" + long), long},
		{"UTF-16", build("\x62\x00\xe9\x20\xac"), "é€"},
		{"numbers", build("\xa3\x01\x02\x03", "\x10\x07", "\x11\x01\x00", "\x13\xff\xff\xff\xff\xff\xff\xff\xff"), []any{int64(7), int64(256), int64(-1)}},
		{"yes, no, nothing, a date", build("\xa4\x01\x02\x03\x04", "\x09", "\x08", "\x00", "\x33\x00\x00\x00\x00\x00\x00\x00\x00"), []any{true, false, nil, nil}},
		{"data", build("\x42\x01\x02"), []byte{1, 2}},
		{"a dictionary", build("\xd2\x01\x02\x03\x04", "\x51a", "\x51b", "\x51c", "\xa0"), map[string]any{"a": "c", "b": []any{}}},
	} {
		got, err := Decode(test.data)
		if err != nil || !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %#v, %v", test.name, got, err)
		}
	}
}

func TestDecodeRefuses(t *testing.T) {
	ends := build("\x53abc")
	for name, data := range map[string][]byte{
		"nothing":                   nil,
		"XML":                       []byte("<?xml version=\"1.0\"?><plist><dict></dict></plist>          "),
		"a list inside itself":      build("\xa1\x00"),
		"an object that is missing": build("\xa1\x07"),
		"text past the end":         build("\x5f\x11\x7f\xffabc"),
		"a name that is a number":   build("\xd1\x01\x01", "\x10\x07"),
		"an unknown kind":           build("\x70"),
		"no table":                  append(ends[:len(ends)-8:len(ends)-8], 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
		// Each list names the next one 14 times: 14^10 objects if all were read.
		"a list that grows": build(func() []string {
			lists := []string{}
			for i := range 10 {
				lists = append(lists, "\xae"+strings.Repeat(string(rune(i+1)), 14))
			}
			return append(lists, "\x09")
		}()...),
	} {
		if got, err := Decode(data); err == nil {
			t.Errorf("%s: got %#v", name, got)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(build("\xd2\x01\x02\x03\x04", "\x51a", "\x51b", "\x51c", "\xa0"))
	f.Add(build("\xa3\x01\x02\x03", "\x10\x07", "\x62\x00\xe9\x20\xac", "\x5f\x10\x03abc"))
	f.Add(build("\xa1\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if value, err := Decode(data); err != nil && value != nil {
			t.Errorf("both a value and an error: %v", err)
		}
	})
}

// One long text, named many times over, would fill the memory.
func TestTextNamedManyTimes(t *testing.T) {
	long := "\x5f\x11\x40\x00" + strings.Repeat("x", 0x4000)
	for count, fits := range map[int]bool{100: true, 5000: false} {
		list := "\xaf\x11" + string([]byte{byte(count >> 8), byte(count)}) + strings.Repeat("\x01", count)
		if _, err := Decode(build(list, long)); (err == nil) != fits {
			t.Errorf("%d times: %v", count, err)
		}
	}
}
