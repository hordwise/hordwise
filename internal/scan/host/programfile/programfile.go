// Package programfile opens programs and libraries (ELF, Windows' PE and macOS' Mach-O) with
// Go's own readers, in a way that a file made for the purpose cannot exhaust the memory with.
//
// Anyone with an account can leave a file where the disk search finds it. Go's readers
// expect a fair one (debug/elf says so itself): they copy the name of every section and
// symbol, and the names may all point into the same long text. A file of under a megabyte
// then takes more memory than any machine has. The names of symbols, which Hordwise does not
// need, are kept from those readers here, and the rest is checked first.
package programfile

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"errors"
	"io"
	"os"

	"github.com/hordwise/hordwise/internal/scan/host/regularfile"
)

// Limits that no real program comes near. A program has some tens of sections.
const (
	maxSections   = 20_000
	maxName       = 256      // of a section
	maxTable      = 64 << 20 // one table of names or symbols (Firefox's largest has 1 MB)
	maxLibraries  = 2_000    // that one file needs
	maxLibrary    = 4_096    // the length of a library's name, or of a list of folders
	maxSymbolText = 64 << 20 // the names of one file's symbols together
)

// ErrUnfair is the error for a file that goes over a limit, or is not put together as any
// program is.
var ErrUnfair = errors.New("not put together as a program is")

// ELF reads the layout of an ELF file, which must stay open while the result is used.
func ELF(file *os.File) (*elf.File, error) {
	if err := checkELF(file); err != nil {
		return nil, err
	}
	return elf.NewFile(file)
}

// PE reads the layout of a Windows file, but not its symbols.
func PE(file *os.File) (*pe.File, error) {
	reader, err := withoutSymbolsPE(file)
	if err != nil {
		return nil, err
	}
	return pe.NewFile(reader)
}

// GoBuild reads what Go recorded in a program that it built.
func GoBuild(path string) (*buildinfo.BuildInfo, error) {
	file, err := regularfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	reader, err := checked(file)
	if err != nil {
		return nil, err
	}
	return buildinfo.Read(reader)
}

// checked gives a reader of a file of any of the three kinds. One of no kind stays as it is:
// Go's readers go by the same first bytes, and refuse it.
func checked(file io.ReaderAt) (io.ReaderAt, error) {
	magic := make([]byte, 4)
	if _, err := file.ReadAt(magic, 0); err != nil {
		return nil, err
	}
	switch {
	case string(magic) == elf.ELFMAG:
		return file, checkELF(file)
	case magic[0] == 'M' && magic[1] == 'Z':
		return withoutSymbolsPE(file)
	case bytes.HasPrefix(magic, []byte{0xfe, 0xed, 0xfa}):
		return withoutSymbolsMachO(file, binary.BigEndian)
	case bytes.HasSuffix(magic, []byte{0xfa, 0xed, 0xfe}):
		return withoutSymbolsMachO(file, binary.LittleEndian)
	}
	return file, nil
}

// checkELF looks at the names of an ELF file's sections.
func checkELF(file io.ReaderAt) error {
	header := make([]byte, 64)
	if n, err := file.ReadAt(header, 0); n < 52 { // the size of the 32-bit one
		return errors.Join(ErrUnfair, err)
	}
	var order binary.ByteOrder = binary.LittleEndian
	if elf.Data(header[elf.EI_DATA]) == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}
	wide := elf.Class(header[elf.EI_CLASS]) == elf.ELFCLASS64
	// Where things are in the file's header, and in that of a section.
	var sections int64
	counts, offsetAt, sectionSize := header[42:52], 16, 40
	if wide {
		sections, counts, offsetAt, sectionSize = int64(order.Uint64(header[40:])), header[54:64], 24, 64
	} else {
		sections = int64(order.Uint32(header[32:]))
	}
	programs, size := order.Uint16(counts[2:]), int64(order.Uint16(counts[4:]))
	count, names := int64(order.Uint16(counts[6:])), int64(order.Uint16(counts[8:]))
	if sections == 0 {
		return nil
	}
	// More than 65,000 of either are counted elsewhere, which no program needs.
	if sections < 0 || count == 0 || count > maxSections || programs == 0xffff || names >= count || size < int64(sectionSize) {
		return ErrUnfair
	}
	section := make([]byte, sectionSize)
	if _, err := file.ReadAt(section, sections+names*size); err != nil {
		return err
	}
	var text, length uint64
	if wide {
		text, length = order.Uint64(section[offsetAt:]), order.Uint64(section[offsetAt+8:])
	} else {
		text, length = uint64(order.Uint32(section[offsetAt:])), uint64(order.Uint32(section[offsetAt+4:]))
	}
	if length > maxTable || text > 1<<62 {
		return ErrUnfair
	}
	name := make([]byte, maxName)
	for i := range count {
		if _, err := file.ReadAt(section[:4], sections+i*size); err != nil {
			return err
		}
		n, _ := file.ReadAt(name, int64(text)+int64(order.Uint32(section))) // it can be at the end of the file
		if n == maxName && !bytes.Contains(name, []byte{0}) {
			return ErrUnfair
		}
	}
	return nil
}

// withoutSymbolsPE gives a Windows file as it is, but for its header saying that there are no
// symbols. Long names of sections are kept beside those, and become short ones.
func withoutSymbolsPE(file io.ReaderAt) (io.ReaderAt, error) {
	start := make([]byte, 64)
	if _, err := file.ReadAt(start, 0); err != nil {
		return nil, err
	}
	at := int64(binary.LittleEndian.Uint32(start[60:])) + 4 // after "PE\0\0"
	header := make([]byte, 20)
	if _, err := file.ReadAt(header, at); err != nil {
		return nil, err
	}
	changed := &overlay{ReaderAt: file}
	changed.put(at+8, make([]byte, 8)) // where the symbols are, and how many
	count := int64(binary.LittleEndian.Uint16(header[2:]))
	if count > maxSections {
		return nil, ErrUnfair
	}
	sections := at + int64(len(header)) + int64(binary.LittleEndian.Uint16(header[16:]))
	for i := range count {
		first := make([]byte, 1)
		if _, err := file.ReadAt(first, sections+i*40); err != nil {
			return nil, err
		}
		if first[0] == '/' {
			changed.put(sections+i*40, []byte("_"))
		}
	}
	return changed, nil
}

// withoutSymbolsMachO does the same for macOS, where two load commands lead to the symbols.
func withoutSymbolsMachO(file io.ReaderAt, order binary.ByteOrder) (io.ReaderAt, error) {
	header := make([]byte, 32)
	if _, err := file.ReadAt(header, 0); err != nil {
		return nil, err
	}
	count, size, at := order.Uint32(header[16:]), int64(order.Uint32(header[20:])), int64(28)
	if order.Uint32(header)&1 == 1 { // 0xfeedfacf: 64 bits
		at = 32
	}
	if count > maxSections || size > maxTable {
		return nil, ErrUnfair
	}
	changed := &overlay{ReaderAt: file}
	command := make([]byte, 8)
	for range count {
		if _, err := file.ReadAt(command, at); err != nil {
			return nil, err
		}
		const symtab, dysymtab, unknown = 0x2, 0xb, 0x7fffffff
		if kind := order.Uint32(command); kind == symtab || kind == dysymtab {
			other := make([]byte, 4)
			order.PutUint32(other, unknown)
			changed.put(at, other)
		}
		length := int64(order.Uint32(command[4:]))
		if length < 8 {
			return nil, ErrUnfair
		}
		at += length
	}
	return changed, nil
}

// overlay is a file with some of its bytes changed, for those who read it.
type overlay struct {
	io.ReaderAt
	changes []change // in order
}

type change struct {
	at   int64
	data []byte
}

func (o *overlay) put(at int64, data []byte) { o.changes = append(o.changes, change{at, data}) }

func (o *overlay) ReadAt(into []byte, offset int64) (int, error) {
	n, err := o.ReaderAt.ReadAt(into, offset)
	for _, c := range o.changes {
		if c.at >= offset+int64(n) {
			break
		}
		if skip := offset - c.at; skip >= int64(len(c.data)) {
			continue
		} else if skip > 0 {
			copy(into[:n], c.data[skip:])
		} else {
			copy(into[-skip:n], c.data)
		}
	}
	return n, err
}
