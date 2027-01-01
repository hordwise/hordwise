package encryptionkeys

// The settings of Bacula's and Bareos's client, which say whether it encrypts its backups and with
// which keys:
//
//	FileDaemon {                       # "Client" in Bareos
//	  PKI Signatures = Yes
//	  PKI Encryption = Yes
//	  PKI Keypair = "/etc/bacula/fd.pem"       # the private key and its certificate
//	  PKI Master Key = "/etc/bacula/master.cert"
//	}
//
// Each backup has a key of its own, which is encrypted with every one of these. Without PKI
// Encryption they only sign.
//
// The same file has the passwords of the programs that may connect. It is read one byte at a time,
// and the value of any other setting is dropped as it passes: it is never kept, not even in
// memory (TestDropsOtherSettings).
//
// Names are written with or without spaces and capitals. A value ends at the end of the line, at
// ";" or at "}", and can be in quotes. "@/a/file" reads another file in its place. Tried with
// Bacula 9.6 and Bareos 26 (2027-01-01).

import (
	"io"
	"path/filepath"
	"slices"
	"strings"
)

// isBaculaSettings says whether a file is the client's settings, by its name. Bareos can have them
// in several files, in folders under bareos-fd.d.
func isBaculaSettings(path string) bool {
	return hasName(path, "bacula-fd.conf") || hasName(path, "bareos-fd.conf") ||
		strings.EqualFold(filepath.Ext(path), ".conf") && strings.Contains(strings.ToLower(filepath.ToSlash(path)), "/bareos-fd.d/")
}

// backupSettings are what a client's settings say of encryption.
type backupSettings struct {
	encrypts bool
	keypair  string
	masters  []string
}

// Limits for a file that somebody made to keep Hordwise busy.
const (
	maxSettingName  = 64
	maxSettingValue = 4096
	maxIncludes     = 100
	maxIncludeDepth = 8
	maxMasterKeys   = 100
)

// baculaReader reads a settings file and those that it names.
type baculaReader struct {
	// open opens a file that the settings name.
	open func(path string) (io.ByteReader, io.Closer, error)

	blocks   []string // the names of the blocks that are open, outermost first
	current  backupSettings
	clients  []backupSettings // one for each client's block that has ended
	includes int
}

// parseBacula gives the settings of each client in a file.
func parseBacula(data io.ByteReader, open func(path string) (io.ByteReader, io.Closer, error)) []backupSettings {
	reader := &baculaReader{open: open}
	reader.read(data, 0)
	return reader.clients
}

// read reads statements until the end of the file.
func (r *baculaReader) read(data io.ByteReader, depth int) {
	name, tooLong := "", false
	above := "" // the name on a line before, as "{" can be on a line of its own
	for {
		c, err := data.ReadByte()
		if err != nil {
			return
		}
		ended := byte(0) // what ended a value, as it can end the block too
		switch c {
		case ' ', '\t', '\r':
			continue
		case '#':
			_ = skipLine(data) // the end of the file is met again above
		case '"':
			readQuoted(data, nil) // the rest of a value that goes on over several lines
		case '@':
			if name == "" {
				r.include(data, depth)
			}
		case '{':
			if name == "" {
				name = above
			}
			r.blocks = append(r.blocks, name)
			if r.inClient() {
				r.current = backupSettings{}
			}
		case '}':
			ended = c
		case '=':
			ended = r.setting(name, data)
		case ';':
		case '\n':
			if name != "" {
				above = name
			}
			name, tooLong = "", false
			continue
		default:
			if tooLong = tooLong || len(name) >= maxSettingName; !tooLong {
				name += strings.ToLower(string(rune(c)))
			}
			continue
		}
		if ended == '}' {
			r.closeBlock()
		}
		name, above, tooLong = "", "", false
	}
}

// inClient says whether the statement being read is the client's own, and not in a block inside it.
func (r *baculaReader) inClient() bool {
	return len(r.blocks) == 1 && (r.blocks[0] == "filedaemon" || r.blocks[0] == "client")
}

func (r *baculaReader) closeBlock() {
	if r.inClient() {
		r.clients = append(r.clients, r.current)
	}
	if len(r.blocks) > 0 {
		r.blocks = r.blocks[:len(r.blocks)-1]
	}
}

// setting reads the value of one of the settings wanted, and drops any other. It gives the
// character that ended the value.
func (r *baculaReader) setting(name string, data io.ByteReader) byte {
	if !r.inClient() || !slices.Contains([]string{"pkiencryption", "pkikeypair", "pkimasterkey"}, name) {
		return readValue(data, nil)
	}
	values := []string{""}
	end := readValue(data, &values)
	switch name {
	case "pkiencryption":
		r.current.encrypts = slices.Contains([]string{"yes", "true", "1"}, strings.ToLower(values[0]))
	case "pkikeypair":
		r.current.keypair = values[0]
	case "pkimasterkey":
		for _, value := range values {
			if value != "" && len(r.current.masters) < maxMasterKeys {
				r.current.masters = append(r.current.masters, value)
			}
		}
	}
	return end
}

// readValue reads a value to its end, and gives the character that ended it. values, which starts
// with one empty value, receives what was read, parted at commas; nil drops it.
func readValue(data io.ByteReader, values *[]string) byte {
	for {
		c, err := data.ReadByte()
		if err != nil {
			return 0
		}
		switch c {
		case '\n', ';', '}':
			return c
		case '#':
			_ = skipLine(data)
			return '\n'
		case '"':
			readQuoted(data, values)
		case ' ', '\t', '\r':
		case ',':
			if values != nil && len(*values) < maxMasterKeys {
				*values = append(*values, "")
			}
		default:
			keepByte(values, c)
		}
	}
}

// readQuoted reads to the closing quotation mark. A backslash keeps the character after it.
func readQuoted(data io.ByteReader, values *[]string) {
	for {
		c, err := data.ReadByte()
		if err != nil || c == '"' {
			return
		}
		if c == '\\' {
			if c, err = data.ReadByte(); err != nil {
				return
			}
		}
		keepByte(values, c)
	}
}

// keepByte adds a character to the last value, if the value is wanted.
func keepByte(values *[]string, c byte) {
	if values == nil {
		return
	}
	if last := &(*values)[len(*values)-1]; len(*last) < maxSettingValue {
		*last += string([]byte{c})
	}
}

// include reads the file that "@" names, in place of the line. "@|" runs a command, which
// Hordwise does not.
func (r *baculaReader) include(data io.ByteReader, depth int) {
	values := []string{""}
	ended := readValue(data, &values)
	path := values[0]
	r.includes++
	if isFullPath(path) && depth < maxIncludeDepth && r.includes <= maxIncludes {
		if included, closer, err := r.open(path); err == nil {
			r.read(included, depth+1)
			closer.Close()
		}
	}
	if ended == '}' {
		r.closeBlock()
	}
}

// isFullPath says whether a path starts at the top, on any system: a scan can be of a copy of
// another's files.
func isFullPath(path string) bool {
	return strings.HasPrefix(path, "/") || len(path) > 2 && path[1] == ':' && (path[2] == '/' || path[2] == '\\')
}
