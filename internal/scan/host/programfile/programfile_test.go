package programfile

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// opened writes a file and opens it.
func opened(t *testing.T, data []byte) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return file
}

// section is one of a made-up ELF file.
type section struct {
	name, kind, link uint32
	flags            uint64
	data             []byte
}

// elf64 makes a library with these sections. The first one (number 1) holds the names.
func elf64(sections ...section) []byte {
	var body, table bytes.Buffer
	order := binary.LittleEndian
	binary.Write(&table, order, elf.Section64{})
	for _, s := range sections {
		binary.Write(&table, order, elf.Section64{Name: s.name, Type: s.kind, Flags: s.flags, Link: s.link, Off: uint64(64 + body.Len()), Size: uint64(len(s.data))})
		body.Write(s.data)
	}
	header := elf.Header64{Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_X86_64), Version: 1, Shoff: uint64(64 + body.Len()),
		Ehsize: 64, Phentsize: 56, Shentsize: 64, Shnum: uint16(len(sections) + 1), Shstrndx: 1}
	copy(header.Ident[:], elf.ELFMAG+"\x02\x01\x01")
	var out bytes.Buffer
	binary.Write(&out, order, header)
	out.Write(body.Bytes())
	out.Write(table.Bytes())
	return out.Bytes()
}

// dynamic makes a dynamic section of tags and places.
func dynamic(pairs ...uint64) []byte {
	out := []byte{}
	for _, n := range pairs {
		out = binary.LittleEndian.AppendUint64(out, n)
	}
	return out
}

func TestReadDynamic(t *testing.T) {
	const needed, rpath, runpath = uint64(elf.DT_NEEDED), uint64(elf.DT_RPATH), uint64(elf.DT_RUNPATH)
	names := section{kind: uint32(elf.SHT_STRTAB), data: []byte("\x00liba.so\x00/r\x00/u\x00" + strings.Repeat("x", 5000) + "\x00no end")}
	read := func(flags uint64, pairs ...uint64) Dynamic {
		file := opened(t, elf64(names, section{kind: uint32(elf.SHT_DYNAMIC), link: 1, flags: flags, data: dynamic(pairs...)}))
		layout, err := ELF(file)
		if err != nil {
			t.Fatal(err)
		}
		return ReadDynamic(file, layout)
	}
	// One is named twice, one is too long, one never ends and one is not in the table.
	got := read(0, needed, 1, needed, 1, rpath, 9, runpath, 12, needed, 15, needed, 5017, needed, 1<<40, 0, 0)
	if want := (Dynamic{[]string{"liba.so"}, []string{"/r"}, []string{"/u"}}); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
	if got := read(uint64(elf.SHF_COMPRESSED), needed, 1, 0, 0, 0, 0); len(got.Needed) != 0 {
		t.Errorf("a compressed one was read: %q", got)
	}
	// Each of these is the same long name from another letter on.
	many := []uint64{}
	for i := range uint64(3 * maxLibraries / 2) {
		many = append(many, needed, 1000+i)
	}
	if got := read(0, many...); len(got.Needed) > maxLibraries {
		t.Errorf("%d libraries", len(got.Needed))
	}
}

// All the sections have one long name, which Go's reader would keep a copy of for each.
func TestLongSectionNames(t *testing.T) {
	sections := []section{{kind: uint32(elf.SHT_STRTAB), name: 1, data: []byte("\x00" + strings.Repeat("x", 10_000) + "\x00")}}
	for range 20 {
		sections = append(sections, section{name: 1, kind: uint32(elf.SHT_PROGBITS)})
	}
	if _, err := ELF(opened(t, elf64(sections...))); !errors.Is(err, ErrUnfair) {
		t.Errorf("got %v", err)
	}
	for i := range sections {
		sections[i].name = 10_000 - 20
	}
	if _, err := ELF(opened(t, elf64(sections...))); err != nil {
		t.Errorf("short names: %v", err)
	}
}

func TestImports(t *testing.T) {
	names := section{kind: uint32(elf.SHT_STRTAB), data: []byte("\x00mine\x00theirs\x00other\x00")}
	var table bytes.Buffer
	for _, s := range []elf.Sym64{{}, {Name: 1, Shndx: 5}, {Name: 6}, {Name: 13}} {
		binary.Write(&table, binary.LittleEndian, s)
	}
	file := opened(t, elf64(names, section{kind: uint32(elf.SHT_DYNSYM), link: 1, data: table.Bytes()}))
	layout, err := ELF(file)
	if err != nil {
		t.Fatal(err)
	}
	all, one := []string{}, []string{}
	if !Imports(file, layout, func(name string) bool { all = append(all, name); return false }) || !slices.Equal(all, []string{"theirs", "other"}) {
		t.Errorf("got %q", all)
	}
	Imports(file, layout, func(name string) bool { one = append(one, name); return true })
	if len(one) != 1 {
		t.Errorf("it went on: %q", one)
	}
	file = opened(t, elf64(names))
	if layout, err = ELF(file); err != nil || Imports(file, layout, func(string) bool { return false }) {
		t.Errorf("a file without symbols: %v", err)
	}
}

// Go's reader gives a Windows file with symbols, and with a long name of a section, neither.
func TestWindowsSymbols(t *testing.T) {
	var out bytes.Buffer
	start := make([]byte, 64)
	copy(start, "MZ")
	start[60] = 64
	out.Write(start)
	out.WriteString("PE\x00\x00")
	// After the headers: one symbol whose name, like the section's, is in the table after it.
	const after = 64 + 4 + 20 + 40
	binary.Write(&out, binary.LittleEndian, pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: 1, PointerToSymbolTable: after, NumberOfSymbols: 1})
	out.Write(append([]byte("/4\x00\x00\x00\x00\x00\x00"), make([]byte, 32)...))
	out.Write(append([]byte{0, 0, 0, 0, 4, 0, 0, 0}, make([]byte, 10)...))
	out.Write(append([]byte{24, 0, 0, 0}, "a name that is long\x00"...))

	if plain, err := pe.NewFile(bytes.NewReader(out.Bytes())); err != nil || len(plain.Symbols) != 1 || plain.Sections[0].Name != "a name that is long" {
		t.Fatalf("the file is not what this test needs: %v, %+v", err, plain)
	}
	file, err := PE(opened(t, out.Bytes()))
	if err != nil || len(file.Symbols) != 0 || len(file.StringTable) != 0 || len(file.Sections) != 1 {
		t.Errorf("got %v, %+v", err, file)
	}
}

func TestMacSymbols(t *testing.T) {
	var out bytes.Buffer
	order := binary.LittleEndian
	binary.Write(&out, order, macho.FileHeader{Magic: macho.Magic64, Cpu: macho.CpuAmd64, Type: macho.TypeExec, Ncmd: 1, Cmdsz: 24})
	out.Write(make([]byte, 4))
	binary.Write(&out, order, macho.SymtabCmd{Cmd: macho.LoadCmdSymtab, Len: 24, Symoff: 56, Nsyms: 1, Stroff: 72, Strsize: 6})
	binary.Write(&out, order, macho.Nlist64{Name: 1})
	out.WriteString("\x00name\x00")
	if plain, err := macho.NewFile(bytes.NewReader(out.Bytes())); err != nil || plain.Symtab == nil || plain.Symtab.Syms[0].Name != "name" {
		t.Fatalf("the file is not what this test needs: %v", err)
	}
	reader, err := checked(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if file, err := macho.NewFile(reader); err != nil || file.Symtab != nil || len(file.Loads) != 1 {
		t.Errorf("got %v, %+v", err, file)
	}
}

// This test's own program is read as Go reads it, on any system.
func TestGoBuild(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	want, err := buildinfo.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := GoBuild(path)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
}

func FuzzProgram(f *testing.F) {
	f.Add(elf64(section{kind: uint32(elf.SHT_STRTAB), data: []byte("\x00a\x00")}, section{kind: uint32(elf.SHT_DYNAMIC), link: 1, data: dynamic(1, 1)}))
	f.Add([]byte("MZ"))
	f.Add([]byte("\xcf\xfa\xed\xfe"))
	f.Fuzz(func(t *testing.T, data []byte) {
		file := opened(t, data)
		if layout, err := ELF(file); err == nil {
			ReadDynamic(file, layout)
			Imports(file, layout, func(string) bool { return false })
		}
		PE(file)
		GoBuild(file.Name())
	})
}

func TestOverlay(t *testing.T) {
	changed := &overlay{ReaderAt: strings.NewReader("0123456789")}
	changed.put(2, []byte("ab"))
	changed.put(7, []byte("XYZ"))
	const want = "01ab456XYZ"
	for from := range len(want) {
		for to := from + 1; to <= len(want); to++ {
			part := make([]byte, to-from)
			if n, err := changed.ReadAt(part, int64(from)); err != nil || string(part[:n]) != want[from:to] {
				t.Errorf("%d to %d: %q, %v", from, to, part, err)
			}
		}
	}
}
