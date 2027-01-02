package rustdesk

import (
	"bytes"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
)

// What RustDesk 1.5.5 sent for direct IP access, and its server 1.1.16 in answer to natTest. older is the
// same as the first with a shorter salt, and without the field at its end.
const (
	computer = "b04a2a0a206b7969777235776272326a716361797834636972363934706b76636637697a671206366965727064082a00"
	server   = "1caa010408b2ff02"
	older    = "484a100a0661626364656612063132333435" + "36"
)

func decoded(t testing.TB, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The recorded computer message names a length of 44 bytes, with the last two outside the hash's own.
func TestRecognises(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		greeting []byte
		want     bool
	}{
		"a computer":          {hash("kyiwr5wbr2jqcayx4cir694pkvcf7izg", "6ierpd"), true},
		"an older one":        {decoded(t, older), true},
		"a server's answer":   {decoded(t, server), false},
		"SSH":                 {[]byte("SSH-2.0-OpenSSH_10.2\r\n"), false},
		"SMTP":                {[]byte("220 mail.example.com ESMTP\r\n"), false},
		"MySQL":               {[]byte("J\x00\x00\x00\x0a8.4.3\x00"), false},
		"nothing":             {nil, false},
		"cut short":           {decoded(t, older)[:9], false},
		"no challenge":        {[]byte{5 << 2, 0x4a, 3, 0x0a, 1, 'a'}, false},
		"an empty salt":       {[]byte{7 << 2, 0x4a, 5, 0x0a, 0, 0x12, 1, 'a'}, false},
		"more than a message": {[]byte{9 << 2, 0x4a, 6, 0x0a, 1, 'a', 0x12, 1, 'a', 0x12}, false},
	} {
		if got := (Scanning{}).Recognises(c.greeting); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// hash makes a computer's first message.
func hash(salt, challenge string) []byte {
	body := append([]byte{0x0a, byte(len(salt))}, salt...)
	body = append(append(body, 0x12, byte(len(challenge))), challenge...)
	message := append([]byte{0x4a, byte(len(body))}, body...)
	return append([]byte{byte(len(message) << 2)}, message...)
}

// serve answers each connection: with first at once, and with answer once the question has come.
func serve(t *testing.T, first, answer []byte) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = conn.Write(first)
				asked := make([]byte, len(natTest))
				if _, err := io.ReadFull(conn, asked); err == nil && bytes.Equal(asked, natTest) {
					_, _ = conn.Write(answer)
				}
			}()
		}
	}()
	return listener.Addr().String()
}

func TestScan(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		first, answer []byte
		kind, service string
	}{
		"a computer":       {hash("abcdef", "123456"), nil, "computer", "RustDesk direct IP access"},
		"a server":         {nil, decoded(t, server), "server", "RustDesk server"},
		"hangs up":         {nil, nil, "", ""},
		"another greeting": {[]byte("220 mail.example.com ESMTP\r\n"), nil, "", ""},
		"another answer":   {nil, []byte("HTTP/1.1 400 Bad Request\r\n\r\n"), "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			report := &netreport.Service{}
			Scanning{}.Scan(report, protocol.Target{Address: serve(t, c.first, c.answer), Timeout: 300 * time.Millisecond})
			got := report.RustDesk
			if got.Kind != c.kind || report.ProtocolName != c.service || got.ServerDetected != (c.kind != "") {
				t.Errorf("got %+v, %q", got, report.ProtocolName)
			}
			if failed := c.kind == ""; failed != (len(got.Problems) == 1) || failed != (len(got.Incomplete) == 1) {
				t.Errorf("problems %q, incomplete %q", got.Problems, got.Incomplete)
			}
		})
	}
}

// TestRecorded reads what the real programs sent.
func TestRecorded(t *testing.T) {
	t.Parallel()
	message, err := readMessage(bytes.NewReader(decoded(t, server)))
	if err != nil || !isNATAnswer(message) {
		t.Errorf("the server's: %x, %v", message, err)
	}
	if !(Scanning{}).Recognises(decoded(t, computer)) {
		t.Error("the computer's is not recognised")
	}
}

func FuzzMessage(f *testing.F) {
	for _, text := range []string{computer, server, older} {
		f.Add(decoded(f, text))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		message, err := readMessage(bytes.NewReader(data))
		if err == nil && isHash(message) && isNATAnswer(message) {
			t.Errorf("both kinds: %x", data)
		}
	})
}
