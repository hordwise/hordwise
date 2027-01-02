package rdp

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// server is a stand-in Remote Desktop server.
type server struct {
	// confirm is its answer to the request for a connection: an X.224 message.
	confirm []byte
	// allowed are the ciphers it accepts. It hangs up on others, as Windows does.
	allowed []uint32
	// always is chosen whatever is offered, if it is not nil (xrdp does this).
	always *uint32
	// certificate goes with the choice.
	certificate []byte
	// silent makes it say nothing about ciphers.
	silent bool
}

// confirmed is an answer of this kind, with its number.
func confirmed(kind byte, value uint32) []byte {
	return binary.LittleEndian.AppendUint32([]byte{14, 0xd0, 0, 0, 0x12, 0x34, 0, kind, 0, 8, 0}, value)
}

// own is a certificate in Microsoft's form, with a key of this size.
func own(bits uint32) []byte {
	le := binary.LittleEndian
	c := le.AppendUint32(nil, 1)                                             // the version
	c = append(c, 1, 0, 0, 0, 1, 0, 0, 0, 6, 0, 0x1c, 1, 'R', 'S', 'A', '1') // RSA, and a key that follows
	c = le.AppendUint32(le.AppendUint32(c, bits/8+8), bits)
	return append(c, make([]byte, bits/8+40)...)
}

func (s server) run(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.serve(t, conn)
		}
	}()
	return listener.Addr().String()
}

func (s server) serve(t *testing.T, conn net.Conn) {
	defer conn.Close()
	request, err := readPacket(conn)
	if err != nil {
		return
	}
	if !bytes.Equal(request, connectionRequest[4:]) {
		t.Errorf("request % x", request)
	}
	if _, err := conn.Write(packet(s.confirm)); err != nil {
		return
	}
	settings, err := readPacket(conn)
	if err != nil {
		return
	}
	// The client's security settings: their kind, their length, and the ciphers.
	_, security, found := bytes.Cut(settings, []byte{2, 0xc0, 12, 0})
	if !found {
		t.Errorf("no security settings in % x", settings)
		return
	}
	offered := binary.LittleEndian.Uint32(security)
	if s.silent {
		_, _ = conn.Read(make([]byte, 1)) // until the client gives up
		return
	}
	if s.always != nil {
		offered = *s.always
	} else if !slices.Contains(s.allowed, offered) {
		return
	}
	_, _ = conn.Write(packet(answer(offered, s.certificate)))
}

// answer is the server's settings, with its choice after another part.
func answer(method uint32, certificate []byte) []byte {
	le := binary.LittleEndian
	security := le.AppendUint32(le.AppendUint32(nil, method), 2)
	if method != 0 {
		security = le.AppendUint32(le.AppendUint32(security, 32), uint32(len(certificate)))
		security = append(append(security, make([]byte, 32)...), certificate...)
	}
	parts := append(block(0x0c01, []byte{4, 0, 8, 0, 0x02, 0x0c, 0, 0}), block(0x0c02, security)...)
	return append(append([]byte("\x02\xf0\x80\x7f\x66 then the usual \x14McDn"), packedLength(len(parts))...), parts...)
}

func scan(address string) string {
	report, err := (&Scanner{Address: address, Timeout: 400 * time.Millisecond}).Scan()
	if err != nil {
		return "error: " + err.Error()
	}
	if report == nil {
		return "refused"
	}
	names := []string{}
	for _, cipher := range report.Ciphers {
		names = append(names, cipher.Name)
	}
	return fmt.Sprintf("%s; %d bits; %d problems, %d notes, %v", strings.Join(names, ", "), report.RSAKeyBits, len(report.Problems), len(report.Notes), report.Incomplete)
}

func TestServers(t *testing.T) {
	t.Parallel()
	none, unknown := uint32(0), uint32(64)
	chosen := confirmed(chose, 0)
	for name, c := range map[string]struct {
		server server
		want   string
	}{
		"every cipher":      {server{confirm: chosen, allowed: []uint32{1, 2, 8, 16}, certificate: own(2048)}, "Triple DES, RC4 with 128-bit keys, RC4 with 56-bit keys, RC4 with 40-bit keys; 2048 bits; 0 problems, 1 notes, []"},
		"the high level":    {server{confirm: chosen, allowed: []uint32{2, 16}, certificate: own(512)}, "Triple DES, RC4 with 128-bit keys; 512 bits; 0 problems, 1 notes, []"},
		"an old server":     {server{confirm: []byte{6, 0xd0, 0, 0, 0, 0, 0}, allowed: []uint32{1}, certificate: own(512)}, "RC4 with 40-bit keys; 512 bits; 0 problems, 1 notes, []"},
		"no encryption":     {server{confirm: chosen, always: &none}, "No encryption; 0 bits; 0 problems, 0 notes, []"},
		"refuses them all":  {server{confirm: chosen}, "; 0 bits; 1 problems, 0 notes, [not tested]"},
		"an unknown cipher": {server{confirm: chosen, always: &unknown}, "; 0 bits; 1 problems, 0 notes, [not tested]"},
		"silent":            {server{confirm: chosen, silent: true}, "; 0 bits; 1 problems, 0 notes, [not tested]"},
		"wants TLS":         {server{confirm: confirmed(refused, 1)}, "refused"},
		"wants NLA":         {server{confirm: confirmed(refused, 5)}, "refused"},
		"picks TLS anyway":  {server{confirm: confirmed(chose, 1)}, "refused"},
		"another answer":    {server{confirm: confirmed(9, 0)}, "error: " + errNotRDP.Error()},
		"another message":   {server{confirm: []byte{6, 0x80, 0, 0, 0, 0, 0}}, "error: " + errNotRDP.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := scan(c.server.run(t)); got != c.want {
				t.Errorf("got  %s\nwant %s", got, c.want)
			}
		})
	}
	if got := scan("127.0.0.1:1"); !strings.HasPrefix(got, "error: ") {
		t.Errorf("nothing there: %s", got)
	}
}

// TestKeySizes: the two forms of certificate, and ones that make no sense.
func TestKeySizes(t *testing.T) {
	t.Parallel()
	le := binary.LittleEndian
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	chain := le.AppendUint32(le.AppendUint32(nil, 2), 1)
	chain = append(le.AppendUint32(chain, uint32(len(certificate))), certificate...)
	security := func(certificate []byte) []byte {
		return append(le.AppendUint32(le.AppendUint32(nil, 0), uint32(len(certificate))), certificate...)
	}
	for name, c := range map[string]struct {
		data []byte
		want int
	}{
		"Microsoft's form": {security(own(1024)), 1024},
		"X.509":            {security(chain), 2048},
		"X.509, cut short": {security(chain[:100]), 0},
		"no certificate":   {security(nil), 0},
		"nothing":          {nil, 0},
		"a false length":   {append(le.AppendUint32(le.AppendUint32(nil, 0xffffffff), 0xffffffff), own(1024)...), 0},
		"a false size":     {security(append([]byte{1, 0, 0, 0}, "....RSA1....\xff\xff\xff\xff"...)), 0},
		"no key":           {security([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0}), 0},
	} {
		if got := keyBits(c.data); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

// FuzzAnswers: no answer makes the reading fail badly.
func FuzzAnswers(f *testing.F) {
	f.Add(answer(2, own(512)))
	f.Add(answer(0, nil))
	f.Add(confirmed(chose, 0))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = readChoice(data)
		_, _ = readConfirm(data)
		_, _ = readPacket(bytes.NewReader(data))
	})
}
