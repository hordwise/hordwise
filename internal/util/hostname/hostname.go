// Package hostname tells names from addresses, and gives a host's name in the
// form a server expects to be asked for.
package hostname

import (
	"net/netip"
	"strings"
)

// IsAddress says whether a host is an IP address and not a name. An IPv6
// address may have a zone ("fe80::1%eth0"), which net.ParseIP does not accept.
func IsAddress(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// ToAskFor is the name to send to a server (TLS's Server Name Indication) and
// to look for in its certificate: the host without the dot that may end a full
// DNS name, or "" for an address, which is never sent (RFC 6066, section 3).
func ToAskFor(host string) string {
	if IsAddress(host) {
		return ""
	}
	return strings.TrimSuffix(host, ".")
}

// AddressToCheck is the address to look for in a certificate: the host if it is an
// address, and "" for a name. It is "" for this machine's own (127.0.0.1) too, which no
// certificate is expected to be issued for.
func AddressToCheck(host string) string {
	address, err := netip.ParseAddr(host)
	if err != nil || address.Unmap().IsLoopback() {
		return ""
	}
	return address.WithZone("").String()
}

// WithoutZone is an address without its zone, which means something only on
// this machine and has no place in a web address. A name is left as it is.
func WithoutZone(host string) string {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.WithZone("").String()
	}
	return host
}
