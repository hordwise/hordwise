package hostname

import (
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// IsPlain says whether a host that another machine named looks like one: an address, or a
// name of letters, digits, dots, hyphens and underscores. Only such a one may be put into a
// command for the reader to copy, as anything else could mean something to their shell, or be
// taken for an option.
func IsPlain(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Zone() == "" || isWord(address.Zone())
	}
	return isWord(host)
}

func isWord(text string) bool {
	return text != "" && text[0] != '-' && !strings.ContainsFunc(text, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsMark(r) && !unicode.IsDigit(r) && !strings.ContainsRune(".-_", r)
	})
}

// IsPort says whether text is a port number, from 1 to 65535 and in digits alone.
func IsPort(text string) bool {
	number, err := strconv.ParseUint(text, 10, 16)
	return err == nil && number > 0
}
