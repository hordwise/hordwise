// Package bplist reads Apple's binary property lists, the form in which macOS keeps
// most of its settings. The standard library has no reader for them.
//
// It reads what settings are made of: dictionaries, lists, texts, whole numbers, data
// and yes or no. A date or a decimal number is read as nil, as Hordwise needs none.
//
// The form: the word "bplist00", the objects, a table of where each object starts, and
// 32 bytes at the end that say where the table is and how wide its numbers are. An
// object names the objects inside it by their number in the table.
package bplist

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"
)

const (
	header      = "bplist00"
	trailerSize = 32

	// maxDepth and maxObjects stop a file made to mislead: a list can name itself, or
	// name one large list many times over.
	maxDepth   = 32
	maxObjects = 1 << 20

	// maxText is the limit for the texts together, as one may be named many times too.
	maxText = 64 << 20
)

// ErrNotBinary means that the data is not a binary property list. It may be one in
// XML, which is plain text.
var ErrNotBinary = errors.New("not a binary property list")

// errDamaged means that something in the list points outside it.
var errDamaged = errors.New("the property list is damaged")

// reader is one list being read.
type reader struct {
	data    []byte
	table   []byte // where each object starts
	width   int    // bytes in each number of the table
	refSize int    // bytes in each object's number
	count   uint64 // how many objects there are
	read    int    // how many have been read, each time one is named
	text    uint64 // how many bytes of text, in the same way
}

// Decode reads a list. It gives a map[string]any, []any, string, int64, []byte, bool
// or nil.
func Decode(data []byte) (any, error) {
	if len(data) < len(header)+trailerSize || string(data[:len(header)]) != header {
		return nil, ErrNotBinary
	}
	trailer := data[len(data)-trailerSize:]
	body := data[:len(data)-trailerSize]
	r := &reader{data: body, width: int(trailer[6]), refSize: int(trailer[7]), count: binary.BigEndian.Uint64(trailer[8:])}
	top, start := binary.BigEndian.Uint64(trailer[16:]), binary.BigEndian.Uint64(trailer[24:])
	if r.width < 1 || r.width > 8 || r.refSize < 1 || r.refSize > 8 || start > uint64(len(body)) ||
		r.count > (uint64(len(body))-start)/uint64(r.width) {
		return nil, errDamaged
	}
	r.table = body[start:]
	value, err := r.object(top, 0)
	if err != nil {
		return nil, err
	}
	return value, nil
}

// number reads a whole number of up to eight bytes.
func number(data []byte) uint64 {
	value := uint64(0)
	for _, b := range data {
		value = value<<8 | uint64(b)
	}
	return value
}

// take gives size bytes from a place, or an error if they are not all there.
func (r *reader) take(at, size uint64) ([]byte, error) {
	length := uint64(len(r.data))
	if at > length || size > length-at {
		return nil, errDamaged
	}
	return r.data[at : at+size], nil
}

// object reads the object with a number, and those inside it.
func (r *reader) object(index uint64, depth int) (any, error) {
	r.read++
	if index >= r.count || depth > maxDepth || r.read > maxObjects {
		return nil, errDamaged
	}
	at := number(r.table[index*uint64(r.width) : (index+1)*uint64(r.width)])
	marker, err := r.take(at, 1)
	if err != nil {
		return nil, err
	}
	kind, low := marker[0]>>4, marker[0]&0x0f
	at++
	switch kind {
	case 0x0:
		switch low {
		case 0x8:
			return false, nil
		case 0x9:
			return true, nil
		}
		return nil, nil
	case 0x1:
		value, _, err := r.integer(at, low)
		return value, err
	case 0x2, 0x3: // a decimal number, a date
		return nil, nil
	}

	size, at, err := r.size(at, low)
	if err != nil {
		return nil, err
	}
	switch kind {
	case 0x4: // data
		return r.take(at, size)
	case 0x5: // ASCII text
		if r.text += size; r.text > maxText {
			return nil, errDamaged
		}
		text, err := r.take(at, size)
		return string(text), err
	case 0x6: // UTF-16 text: size counts units of two bytes
		return r.utf16Text(at, size)
	case 0xa, 0xc: // a list, a set
		return r.list(at, size, depth)
	case 0xd:
		return r.dictionary(at, size, depth)
	}
	return nil, fmt.Errorf("the property list holds an unknown kind of object (%#x)", kind)
}

// integer reads a whole number of 2^power bytes, and gives the place after it.
func (r *reader) integer(at uint64, power byte) (int64, uint64, error) {
	if power > 4 {
		return 0, 0, errDamaged
	}
	size := uint64(1) << power
	data, err := r.take(at, size)
	if err != nil {
		return 0, 0, err
	}
	// Sixteen bytes are used for large numbers without a sign. The last eight are enough here.
	return int64(number(data[max(0, len(data)-8):])), at + size, nil
}

// size reads how long an object is: the low half of its first byte, or if that is
// 15, a whole number after it. It gives the place where the contents start.
func (r *reader) size(at uint64, low byte) (size, contents uint64, err error) {
	if low != 0x0f {
		return uint64(low), at, nil
	}
	marker, err := r.take(at, 1)
	if err != nil {
		return 0, 0, err
	}
	if marker[0]>>4 != 0x1 {
		return 0, 0, errDamaged
	}
	value, after, err := r.integer(at+1, marker[0]&0x0f)
	if err != nil || value < 0 || uint64(value) > uint64(len(r.data)) {
		return 0, 0, errDamaged
	}
	return uint64(value), after, nil
}

func (r *reader) utf16Text(at, size uint64) (any, error) {
	if r.text += 2 * size; r.text > maxText {
		return nil, errDamaged
	}
	data, err := r.take(at, 2*size)
	if err != nil {
		return nil, err
	}
	units := make([]uint16, size)
	for i := range units {
		units[i] = binary.BigEndian.Uint16(data[2*i:])
	}
	return string(utf16.Decode(units)), nil
}

// members reads count objects whose numbers are listed from a place.
func (r *reader) members(at, count uint64, depth int) ([]any, error) {
	numbers, err := r.take(at, count*uint64(r.refSize))
	if err != nil {
		return nil, err
	}
	members := []any{}
	for ; len(numbers) > 0; numbers = numbers[r.refSize:] {
		member, err := r.object(number(numbers[:r.refSize]), depth+1)
		if err != nil {
			return nil, err
		}
		members = append(members, member)
	}
	return members, nil
}

func (r *reader) list(at, count uint64, depth int) (any, error) {
	members, err := r.members(at, count, depth)
	if err != nil {
		return nil, err
	}
	return members, nil
}

// dictionary reads a dictionary: the numbers of its names, then those of its values.
func (r *reader) dictionary(at, count uint64, depth int) (any, error) {
	names, err := r.members(at, count, depth)
	if err != nil {
		return nil, err
	}
	values, err := r.members(at+count*uint64(r.refSize), count, depth)
	if err != nil {
		return nil, err
	}
	result := make(map[string]any, len(names))
	for i, name := range names {
		text, ok := name.(string)
		if !ok {
			return nil, errDamaged
		}
		result[text] = values[i]
	}
	return result, nil
}
