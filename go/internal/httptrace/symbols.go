package httptrace

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

// The limits on what is read from an executable. The command decides what the
// executables that it starts contain, and the engine that reads them is not
// subject to the limits of the command. Node.js has 200000 symbols whose names
// take 12 MB.
const (
	maxTable    = 64 << 20
	maxHeaders  = 4096
	maxNames    = 1 << 20
	maxMatches  = 1024
	sectionSize = 64
	segmentSize = 56
	headerSize  = 64
)

var errNotSupported = errors.New("not an executable of a supported kind")

// programSymbols finds functions in an executable. It reads the symbol tables
// as they are instead of decoding every entry: probes have to be in place
// before a program that has just started makes its first request.
//
// The standard library's debug/elf and debug/gosym are not made for hostile
// files: a small one can have them allocate gigabytes.
type programSymbols struct {
	r        io.ReaderAt
	entry    uint64
	sections []section
	segments []segment // the executable ones
}

type section struct {
	name         string
	kind         elf.SectionType
	flags        elf.SectionFlag
	address      uint64
	offset, size uint64
	link         uint32
}

type segment struct {
	address, offset, size uint64
}

// newProgramSymbols reads the headers of an executable. It fails for anything
// but a 64-bit little-endian ELF file, the only kind the tracer supports.
func newProgramSymbols(r io.ReaderAt) (*programSymbols, error) {
	header, err := readAt(r, 0, headerSize, headerSize)
	if err != nil {
		return nil, err
	}
	kind := elf.Type(binary.LittleEndian.Uint16(header[16:]))
	if string(header[:4]) != elf.ELFMAG || elf.Class(header[4]) != elf.ELFCLASS64 || elf.Data(header[5]) != elf.ELFDATA2LSB ||
		(kind != elf.ET_EXEC && kind != elf.ET_DYN) ||
		binary.LittleEndian.Uint16(header[54:]) != segmentSize {
		return nil, errNotSupported
	}
	s := &programSymbols{r: r, entry: binary.LittleEndian.Uint64(header[24:])}

	count := uint64(binary.LittleEndian.Uint16(header[56:]))
	data, err := readAt(r, binary.LittleEndian.Uint64(header[32:]), count*segmentSize, maxHeaders*segmentSize)
	if err != nil {
		return nil, err
	}
	for ; len(data) > 0; data = data[segmentSize:] {
		if elf.ProgType(binary.LittleEndian.Uint32(data)) == elf.PT_LOAD && elf.ProgFlag(binary.LittleEndian.Uint32(data[4:]))&elf.PF_X != 0 {
			s.segments = append(s.segments, segment{
				offset:  binary.LittleEndian.Uint64(data[8:]),
				address: binary.LittleEndian.Uint64(data[16:]),
				size:    binary.LittleEndian.Uint64(data[32:]),
			})
		}
	}

	count = uint64(binary.LittleEndian.Uint16(header[60:]))
	if count == 0 || binary.LittleEndian.Uint16(header[58:]) != sectionSize {
		return nil, errNotSupported
	}
	if data, err = readAt(r, binary.LittleEndian.Uint64(header[40:]), count*sectionSize, maxHeaders*sectionSize); err != nil {
		return nil, err
	}
	names := make([]uint32, 0, count)
	for ; len(data) > 0; data = data[sectionSize:] {
		names = append(names, binary.LittleEndian.Uint32(data))
		s.sections = append(s.sections, section{
			kind:    elf.SectionType(binary.LittleEndian.Uint32(data[4:])),
			flags:   elf.SectionFlag(binary.LittleEndian.Uint64(data[8:])),
			address: binary.LittleEndian.Uint64(data[16:]),
			offset:  binary.LittleEndian.Uint64(data[24:]),
			size:    binary.LittleEndian.Uint64(data[32:]),
			link:    binary.LittleEndian.Uint32(data[40:]),
		})
	}
	index := int(binary.LittleEndian.Uint16(header[62:]))
	if index >= len(s.sections) {
		return nil, errNotSupported
	}
	table, err := s.read(&s.sections[index], maxNames)
	if err != nil {
		return nil, err
	}
	for i, at := range names {
		// No section that is looked for has a longer name.
		s.sections[i].name = textAt(table, uint64(at), 32)
	}
	return s, nil
}

// readAt reads size bytes, or fails when that is more than limit.
func readAt(r io.ReaderAt, offset, size, limit uint64) ([]byte, error) {
	if size > limit || offset > 1<<62 {
		return nil, errNotSupported
	}
	data := make([]byte, size)
	if n, err := r.ReadAt(data, int64(offset)); n < len(data) {
		return nil, err
	}
	return data, nil
}

// read returns what a section holds in the file. Compressed sections are left
// out: the tables of a program that runs are not compressed.
func (s *programSymbols) read(section *section, limit uint64) ([]byte, error) {
	if section.kind == elf.SHT_NOBITS || section.flags&elf.SHF_COMPRESSED != 0 {
		return nil, errNotSupported
	}
	return readAt(s.r, section.offset, section.size, limit)
}

// textAt returns the string at an offset of a table, without the part beyond
// limit.
func textAt(table []byte, at, limit uint64) string {
	if at >= uint64(len(table)) {
		return ""
	}
	text := table[at:min(at+limit, uint64(len(table)))]
	if end := bytes.IndexByte(text, 0); end >= 0 {
		text = text[:end]
	}
	return string(text)
}

func (s *programSymbols) section(name string) *section {
	for i := range s.sections {
		if s.sections[i].name == name {
			return &s.sections[i]
		}
	}
	return nil
}

// find returns the offsets in the file of those functions among names that the
// executable defines.
func (s *programSymbols) find(names ...string) map[string]uint64 {
	found := make(map[string]uint64)
	// The dynamic symbols are far fewer. A program that exports OpenSSL's
	// functions has all of them there.
	for _, kind := range []elf.SectionType{elf.SHT_DYNSYM, elf.SHT_SYMTAB} {
		for i := range s.sections {
			if s.sections[i].kind == kind && len(found) == 0 {
				s.search(&s.sections[i], names, found)
				break
			}
		}
	}
	return found
}

// The layout of an entry of a 64-bit symbol table.
const (
	symbolSize    = 24
	symbolInfo    = 4
	symbolSection = 6
	symbolValue   = 8
)

// search adds the functions among names that the symbol table defines to found.
func (s *programSymbols) search(table *section, names []string, found map[string]uint64) {
	if int64(table.link) >= int64(len(s.sections)) {
		return
	}
	text, err := s.read(&s.sections[table.link], maxTable)
	if err != nil {
		return
	}
	// A name can be the end of a longer one, and be in the table for both.
	wanted := make(map[uint32]string)
	for _, name := range names {
		for _, at := range indexAll(text, name+"\x00") {
			wanted[at] = name
		}
	}
	if len(wanted) == 0 {
		return
	}
	symbols, err := s.read(table, maxTable)
	if err != nil {
		return
	}
	for ; len(symbols) >= symbolSize; symbols = symbols[symbolSize:] {
		name, ok := wanted[binary.LittleEndian.Uint32(symbols)]
		if !ok || elf.ST_TYPE(symbols[symbolInfo]) != elf.STT_FUNC ||
			binary.LittleEndian.Uint16(symbols[symbolSection:]) == uint16(elf.SHN_UNDEF) {
			continue
		}
		if offset, ok := s.fileOffset(binary.LittleEndian.Uint64(symbols[symbolValue:])); ok {
			found[name] = offset
		}
	}
}

// indexAll returns where text occurs in table, up to maxMatches times.
func indexAll(table []byte, text string) []uint32 {
	var all []uint32
	for at := 0; len(all) < maxMatches; {
		i := bytes.Index(table[at:], []byte(text))
		if i < 0 {
			break
		}
		all = append(all, uint32(at+i))
		at += i + 1
	}
	return all
}

// fileOffset converts the address of a function to its offset in the file.
func (s *programSymbols) fileOffset(address uint64) (uint64, bool) {
	for _, segment := range s.segments {
		if address >= segment.address && address-segment.address < segment.size {
			return address - segment.address + segment.offset, true
		}
	}
	return 0, false
}

// goTLSWrite is the method through which Go programs send data over TLS.
const goTLSWrite = "crypto/tls.(*Conn).Write"

// findGoTLSWrite returns the offset of goTLSWrite in the file of a Go program.
func (s *programSymbols) findGoTLSWrite() (uint64, bool) {
	if s.section(".go.buildinfo") == nil {
		return 0, false
	}
	if offset, ok := s.find(goTLSWrite)[goTLSWrite]; ok {
		return offset, true
	}
	return s.findStrippedGoTLSWrite()
}

// The first four bytes of .gopclntab in the Go versions that pass arguments in
// registers, which the probe relies on.
const (
	goTable117 = 0xfffffffa
	goTable118 = 0xfffffff0
	goTable120 = 0xfffffff1
)

// findStrippedGoTLSWrite uses the table the Go runtime prints stack traces
// from, which stripping leaves in place. Its addresses are relative to a start
// that newer Go versions do not record, so they are trusted only when the entry
// point of the program is where the table says: a probe in the middle of an
// instruction would crash the program. That leaves out stripped programs that
// the C linker built.
//
// The table is described in runtime/symtab.go (pcHeader, functab and _func).
func (s *programSymbols) findStrippedGoTLSWrite() (uint64, bool) {
	text, lines := s.section(".text"), s.section(".gopclntab")
	if lines == nil {
		// Go before 1.26 names it so in position-independent programs.
		lines = s.section(".data.rel.ro.gopclntab")
	}
	if text == nil || lines == nil {
		return 0, false
	}
	data, err := s.read(lines, maxTable)
	if err != nil || len(data) < 72 || data[7] != 8 {
		return 0, false
	}
	word := func(i int) uint64 { return binary.LittleEndian.Uint64(data[8+8*i:]) }
	// An entry of the function table is an address and the offset of the
	// function's description, which repeats the address before the offset of
	// the name.
	var names, functions uint64
	size, start := uint64(4), text.address
	switch binary.LittleEndian.Uint32(data) {
	case goTable118, goTable120:
		names, functions = word(3), word(7)
	case goTable117:
		names, functions = word(2), word(6)
		size, start = 8, 0
	default:
		return 0, false
	}
	count := word(0)
	if names >= uint64(len(data)) || functions >= uint64(len(data)) {
		return 0, false
	}
	table, nameTable := data[functions:], data[names:]
	number := func(at uint64) (uint64, bool) {
		if at+size > uint64(len(table)) {
			return 0, false
		}
		if size == 8 {
			return binary.LittleEndian.Uint64(table[at:]), true
		}
		return uint64(binary.LittleEndian.Uint32(table[at:])), true
	}
	wanted := make(map[uint32]bool)
	for _, at := range indexAll(nameTable, goTLSWrite+"\x00") {
		wanted[at] = true
	}
	if len(wanted) == 0 || count > uint64(len(table))/(2*size) {
		return 0, false
	}
	write, anchored := uint64(0), false
	for i := range count {
		address, _ := number(2 * size * i)
		description, _ := number(2*size*i + size)
		if description > uint64(len(table)) || description+size+4 > uint64(len(table)) {
			return 0, false
		}
		name := binary.LittleEndian.Uint32(table[description+size:])
		address += start
		if wanted[name] {
			write = address
		}
		if address == s.entry {
			anchored = strings.HasPrefix(textAt(nameTable, uint64(name), 32), "_rt0_")
		}
	}
	if write == 0 || !anchored {
		return 0, false
	}
	return s.fileOffset(write)
}
