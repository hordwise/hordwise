package encryptionkeys

import (
	"encoding/hex"
	"io"
	"strings"
)

// listReader reads the brackets and words of an S-expression, one at a time. It never reads past
// the end of the word it gives, but for the bracket that ends a plain word, which it keeps.
type listReader struct {
	data   io.ByteReader
	kept   byte // read already, 0 for none
	failed bool // the list ended, or is not one
}

// next gives "(", ")", or the value of a word, which has one of four forms: plain (rsa), quoted
// ("NIST P-256"), in hexadecimal (#00A8...#) or with its length before it (3:rsa). After a
// failure it gives "" for ever.
func (l *listReader) next() string {
	c := l.read()
	for c == ' ' || c == '\t' || c == '\n' || c == '\r' {
		c = l.read()
	}
	switch {
	case l.failed:
		return ""
	case c == '(' || c == ')':
		return string(rune(c))
	case c == '"':
		// The names that matter here have no escapes: a value with one is not understood.
		text := l.until('"')
		if strings.Contains(text, `\`) {
			return l.fail()
		}
		return text
	case c == '#':
		digits := strings.Join(strings.Fields(l.until('#')), "") // it can go over several lines
		value, err := hex.DecodeString(digits)
		if err != nil {
			return l.fail()
		}
		return string(value)
	case c >= '0' && c <= '9':
		return l.counted(int(c - '0'))
	}
	word := []byte{}
	for ; isWordCharacter(c); c = l.read() {
		if word = append(word, c); len(word) > maxWord {
			return l.fail()
		}
	}
	if len(word) == 0 || l.failed {
		return l.fail()
	}
	l.kept = c
	return string(word)
}

// read gives the next byte, 0 after a failure.
func (l *listReader) read() byte {
	if l.kept != 0 {
		c := l.kept
		l.kept = 0
		return c
	}
	if l.failed {
		return 0
	}
	c, err := l.data.ReadByte()
	if err != nil {
		l.failed = true
		return 0
	}
	return c
}

func (l *listReader) fail() string {
	l.failed, l.kept = true, 0
	return ""
}

// until reads up to the character that ends a word, which is not part of it.
func (l *listReader) until(end byte) string {
	text := []byte{}
	for c := l.read(); c != end; c = l.read() {
		if l.failed || len(text) >= maxWord {
			return l.fail()
		}
		text = append(text, c)
	}
	return string(text)
}

// counted reads a word that has its length before it, whose first digit was read already.
func (l *listReader) counted(length int) string {
	for c := l.read(); c != ':'; c = l.read() {
		if c < '0' || c > '9' {
			return l.fail()
		}
		if length = length*10 + int(c-'0'); length > maxWord {
			return l.fail()
		}
	}
	text := []byte{}
	for range length {
		c := l.read()
		if l.failed {
			return ""
		}
		text = append(text, c)
	}
	return string(text)
}

func isWordCharacter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-./_:*+=", c) >= 0 && c != 0
}

// unfolded reads a value that goes over several lines as one: a line break and the space after it
// are not part of it. A line that starts with anything else is not part of the value, and ends it.
type unfolded struct {
	data  io.ByteReader
	ended bool
}

func (u *unfolded) ReadByte() (byte, error) {
	for !u.ended {
		c, err := u.data.ReadByte()
		if err != nil || c != '\n' {
			return c, err
		}
		if c, err = u.data.ReadByte(); err != nil {
			return 0, err
		}
		u.ended = c != ' '
	}
	return 0, io.EOF
}
