package vnc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
	"github.com/hordwise/hordwise/internal/util/connect/connecttest"
)

// appleAnswer is a Mac's answer to the request for its key.
func appleAnswer(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	body := append(binary.BigEndian.AppendUint32([]byte{0, 1}, uint32(len(der))), der...)
	return string(binary.BigEndian.AppendUint32(nil, uint32(len(body)+1))) + string(body) + "\x00"
}

// TestMac has what macOS 26 offers. Three connections are made, one for the list and one for each
// size, and nothing is sent for the types that start with a user name or a ticket.
func TestMac(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const offers = "RFB 003.889\n\x04\x1e\x21\x24\x23"
	server := &connecttest.Server{Says: []string{offers, offers + "\x00\x05\x02\x00", offers + appleAnswer(t, &key.PublicKey)}}
	report := &netreport.Service{ProtocolName: Scanning{}.Service("")}
	Scanning{}.Scan(report, protocol.Target{Address: "192.0.2.1:5900", Via: server})
	got := []string{}
	for _, entry := range report.VNC.SecurityTypes {
		got = append(got, entry.Name+" "+strconv.Itoa(int(entry.KeyBits))+" "+strings.Join(entry.Cryptography(), "+"))
	}
	want := []string{"Apple Diffie-Hellman 4096 DHE+MD5+AES-128+FFDH-4096", "Apple RSA 2048 RSA-key-transport+RSA+RSA-2048", "Apple SRP 0 DHE+SHA-512", "Apple Kerberos 0 "}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if report.ProtocolName != "macOS Screen Sharing (VNC)" || len(report.VNC.Problems) != 0 || len(report.VNC.Notes) != 1 || len(server.Conns) != 3 {
		t.Errorf("%q, problems %q, notes %q, %d connections", report.ProtocolName, report.VNC.Problems, report.VNC.Notes, len(server.Conns))
	}
	if sent := server.Conns[2].Sent.String(); sent != "RFB 003.008\n\x21\x00\x00\x00\x0a\x01\x00RSA1\x00\x00\x00\x00" {
		t.Errorf("sent %q", sent)
	}
}

// TestAppleKeyNotRead: a wrong answer is a problem, and no size.
func TestAppleKeyNotRead(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for want, answer := range map[string]string{
		"as the server closed the connection": "\x00\x00\x01\x2d\x00\x01\x00\x00\x01\x26\x30",
		"the key is too long":                 "\x00\x00\x01\x2d\x00\x01\xff\xff\xff\xff",
		"is not a public key":                 "\x00\x00\x00\x0a\x00\x01\x00\x00\x00\x02ab",
		"is not an RSA key":                   appleAnswer(t, &other.PublicKey),
	} {
		const offers = "RFB 003.889\n\x01\x21"
		report, _ := (&Scanner{Via: &connecttest.Server{Says: []string{offers, offers + answer}}}).Scan()
		if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "could not read the Apple RSA key") || !strings.Contains(report.Problems[0], want) || report.SecurityTypes[0].KeyBits != 0 {
			t.Errorf("%s: %+v", want, report)
		}
	}
}
