// Package keychain reads the certificates in a macOS keychain file, in the older form whose files
// start with "kych". macOS still uses it for the machine's own keychains. The standard library has
// no reader for it.
//
// Certificates are public, and are not encrypted in the file. Private keys and passwords are: they
// are never read, and only whether there is a private key is told.
//
// The form, as seen in files that macOS 26.7 made (2027-01-01): numbers have four bytes, the highest first.
// A header says where the list of tables is, and each table holds the records of one type. Places are
// counted from the start of what holds them: the list, the table or the record.
package keychain

import (
	"encoding/binary"
	"errors"
	"io"
)

// ErrNotKeychain means that the file is not a keychain in this form.
var ErrNotKeychain = errors.New("it is not a keychain in a form that Hordwise knows")

// errDamaged means that something in the file points outside it.
var errDamaged = errors.New("the keychain is damaged")

// The types of record that matter here.
const (
	privateKeys  = 0x10
	certificates = 0x80001000
)

// The limits stop a damaged file from taking much time or memory. A keychain has about a dozen tables.
const (
	maxTables      = 1000
	maxRecords     = 10000
	maxCertificate = 1 << 20
)

// Contents is what a keychain holds, as far as it is read.
type Contents struct {
	Certificates  [][]byte // in DER form
	HasPrivateKey bool
}

// reader reads numbers from a file, and remembers the first fault.
type reader struct {
	file io.ReaderAt
	err  error
}

// numbers reads as many numbers as asked for, or gives zeros.
func (r *reader) numbers(at int64, count int) []uint32 {
	found, data := make([]uint32, count), make([]byte, 4*count)
	if r.err != nil {
		return found
	}
	if _, err := r.file.ReadAt(data, at); err != nil {
		r.err = errDamaged
		return found
	}
	for i := range found {
		found[i] = binary.BigEndian.Uint32(data[4*i:])
	}
	return found
}

// Read gives the certificates in a keychain.
func Read(file io.ReaderAt) (Contents, error) {
	start := make([]byte, 4)
	if _, err := file.ReadAt(start, 0); err != nil || string(start) != "kych" {
		return Contents{}, ErrNotKeychain
	}
	r := &reader{file: file}
	list := int64(r.numbers(12, 1)[0])
	count := r.numbers(list+4, 1)[0]
	if r.err == nil && count > maxTables {
		return Contents{}, errDamaged
	}
	contents := Contents{}
	for _, place := range r.numbers(list+8, int(count)) {
		table := list + int64(place)
		header := r.numbers(table, 7) // size, type, records in use, three places, and places for records
		if r.err != nil {
			return Contents{}, r.err
		}
		switch header[1] {
		case privateKeys:
			contents.HasPrivateKey = contents.HasPrivateKey || header[2] > 0
		case certificates:
			if header[6] > maxRecords {
				return Contents{}, errDamaged
			}
			for _, record := range r.numbers(table+28, int(header[6])) {
				if record == 0 || record%4 != 0 {
					continue // a place that is not in use
				}
				if der := r.certificate(table + int64(record)); der != nil {
					contents.Certificates = append(contents.Certificates, der)
				}
			}
		}
	}
	return contents, r.err
}

// certificate reads one record. Its certificate comes after fifteen numbers, of which the fifth is its length.
func (r *reader) certificate(record int64) []byte {
	const numbers = 15
	header := r.numbers(record, numbers)
	if r.err != nil {
		return nil
	}
	if header[4] > maxCertificate {
		r.err = errDamaged
		return nil
	}
	der := make([]byte, header[4])
	if _, err := r.file.ReadAt(der, record+4*numbers); err != nil {
		r.err = errDamaged
		return nil
	}
	return der
}
