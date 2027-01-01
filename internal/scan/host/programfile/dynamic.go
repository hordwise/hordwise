package programfile

import (
	"bytes"
	"debug/elf"
	"io"
	"os"
	"slices"
)

// Dynamic is what an ELF file asks of the system when it is started.
type Dynamic struct {
	Needed         []string // the libraries, each once
	RPath, RunPath []string // lists of folders to look in, as written
}

// ReadDynamic reads an ELF file's dynamic section. What is past a limit is left out.
func ReadDynamic(file *os.File, layout *elf.File) Dynamic {
	var found Dynamic
	entries, names := tables(file, layout, elf.SHT_DYNAMIC)
	size := 8
	if layout.Class == elf.ELFCLASS64 {
		size = 16
	}
	for ; len(entries) >= size && len(found.Needed) < maxLibraries; entries = entries[size:] {
		var tag elf.DynTag
		var at uint64
		if size == 16 {
			tag, at = elf.DynTag(layout.ByteOrder.Uint64(entries)), layout.ByteOrder.Uint64(entries[8:])
		} else {
			tag, at = elf.DynTag(layout.ByteOrder.Uint32(entries)), uint64(layout.ByteOrder.Uint32(entries[4:]))
		}
		var list *[]string
		switch tag {
		case elf.DT_NEEDED:
			list = &found.Needed
		case elf.DT_RPATH:
			list = &found.RPath
		case elf.DT_RUNPATH:
			list = &found.RunPath
		default:
			continue
		}
		if name := nameAt(names, at); len(name) > 0 && len(name) <= maxLibrary && !slices.Contains(*list, string(name)) {
			*list = append(*list, string(name))
		}
	}
	return found
}

// Imports calls each with the name of every symbol that an ELF file expects a library to
// supply, until it says that it has seen enough. read is false if the table cannot be read
// to the end.
func Imports(file *os.File, layout *elf.File, each func(name string) (enough bool)) (read bool) {
	symbols, names := tables(file, layout, elf.SHT_DYNSYM)
	size, sectionAt := elf.Sym32Size, 14
	if layout.Class == elf.ELFCLASS64 {
		size, sectionAt = elf.Sym64Size, 6
	}
	if len(symbols) < size {
		return false
	}
	total := 0
	for symbols = symbols[size:]; len(symbols) >= size; symbols = symbols[size:] { // the first is always empty
		if elf.SectionIndex(layout.ByteOrder.Uint16(symbols[sectionAt:])) != elf.SHN_UNDEF {
			continue
		}
		name := nameAt(names, uint64(layout.ByteOrder.Uint32(symbols)))
		if total += len(name); total > maxSymbolText {
			return false
		}
		if each(string(name)) {
			break
		}
	}
	return true
}

// tables gives the contents of the first section of a kind, and of the one with its names:
// nothing if either is not there, is compressed (none of these ever is), or is over the limit.
func tables(file *os.File, layout *elf.File, kind elf.SectionType) (entries, names []byte) {
	section := layout.SectionByType(kind)
	if section == nil || section.Link == 0 || int64(section.Link) >= int64(len(layout.Sections)) {
		return nil, nil
	}
	contents := func(s *elf.Section) []byte {
		// A file of debugging symbols has the headers without the contents (SHT_NOBITS).
		if s.Type == elf.SHT_NOBITS || s.Flags&elf.SHF_COMPRESSED != 0 || s.FileSize > maxTable {
			return nil
		}
		data, err := io.ReadAll(io.NewSectionReader(file, int64(s.Offset), int64(s.FileSize)))
		if err != nil {
			return nil
		}
		return data
	}
	return contents(section), contents(layout.Sections[section.Link])
}

// nameAt gives the text at a place in a table of names, up to its zero byte.
func nameAt(names []byte, at uint64) []byte {
	if at >= uint64(len(names)) {
		return nil
	}
	end := bytes.IndexByte(names[at:], 0)
	if end < 0 {
		return nil
	}
	return names[at:][:end]
}
