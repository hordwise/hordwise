package spice

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
)

// serverKey is a key as a server sends it, in its full place.
var serverKey = sync.OnceValue(func() []byte {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil || len(der) != keyLength {
		panic(fmt.Sprint(len(der), err))
	}
	return der
})

// reply is a server's answer.
func reply(code uint32, key []byte, capabilities ...uint32) []byte {
	le := binary.LittleEndian
	body := append(le.AppendUint32(nil, code), append(key, make([]byte, keyLength-len(key))...)...)
	body = le.AppendUint32(le.AppendUint32(le.AppendUint32(body, uint32(len(capabilities))), 0), answerLength)
	for _, word := range capabilities {
		body = le.AppendUint32(body, word)
	}
	return append(le.AppendUint32([]byte(magic+"\x02\x00\x00\x00\x02\x00\x00\x00"), uint32(len(body))), body...)
}

// start runs a stand-in server that gives each channel its answer, and hangs up on one with none.
func start(t *testing.T, answers map[byte][]byte, config *tls.Config) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if config != nil {
		listener = tls.NewListener(listener, config)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				first := make([]byte, len(request(0)))
				if _, err := io.ReadFull(conn, first); err != nil {
					return
				}
				if !bytes.HasPrefix(first, []byte(magic)) {
					_, _ = conn.Write(reply(2, nil)) // as QEMU does
					return
				}
				if got := answers[first[headerLength+4]]; string(got) == "silent" {
					_, _ = conn.Read(make([]byte, 1)) // until the client gives up
				} else {
					_, _ = conn.Write(got)
				}
			}()
		}
	}()
	return listener.Addr().String()
}

const both = canSelectLogin | canPassword

// TestWithoutTLS has servers that accept and refuse channels, and ones that are not SPICE's.
func TestWithoutTLS(t *testing.T) {
	t.Parallel()
	ok, needsTLS := reply(answerOK, serverKey(), both), reply(answerNeedsTLS, nil)
	for name, c := range map[string]struct {
		answers map[byte][]byte
		want    string
	}{
		"accepts all":       {map[byte][]byte{1: ok, 2: ok, 3: ok}, "2.2 Main+ Screen+ Keyboard and mouse+; Password, encrypted with RSA 1024; 0 problems, 1 notes; false"},
		"TLS for some":      {map[byte][]byte{1: needsTLS, 2: ok}, "2.2 Main- Screen+; Password, encrypted with RSA 1024; 0 problems, 1 notes; false"},
		"TLS for all":       {map[byte][]byte{1: needsTLS, 2: needsTLS}, "2.2 Main- Screen-;  0; 0 problems, 0 notes; false"},
		"SASL":              {map[byte][]byte{1: reply(answerOK, serverKey(), canSelectLogin|canSASL)}, "2.2 Main+; SASL 0; 0 problems, 0 notes; false"},
		"both logins":       {map[byte][]byte{1: reply(answerOK, serverKey(), both|canSASL)}, "2.2 Main+; Password, encrypted with RSA, SASL 1024; 0 problems, 1 notes; false"},
		"an old server":     {map[byte][]byte{1: reply(answerOK, serverKey())}, "2.2 Main+; Password, encrypted with RSA 1024; 0 problems, 1 notes; false"},
		"no login it knows": {map[byte][]byte{1: reply(answerOK, nil, canSelectLogin)}, "2.2 Main+;  0; 0 problems, 0 notes; false"},
		"another error":     {map[byte][]byte{1: reply(7, nil)}, "2.2;  0; 1 problems, 0 notes; false"},
		"falls silent":      {map[byte][]byte{1: ok, 2: []byte("silent")}, "2.2 Main+; Password, encrypted with RSA 1024; 1 problems, 0 notes; false"},
		"hangs up":          {nil, ";  0; 1 problems, 0 notes; true"},
		"a TLS alert":       {map[byte][]byte{1: []byte("\x15\x03\x03\x00\x02\x02\x16")}, ";  0; 1 problems, 0 notes; true"},
		"another protocol":  {map[byte][]byte{1: []byte("HTTP/1.1 400 Bad Request\r\n\r\n")}, ";  0; 1 problems, 0 notes; false"},
		"a false length":    {map[byte][]byte{1: []byte(magic + "\x02\x00\x00\x00\x02\x00\x00\x00\xff\xff\xff\xff")}, ";  0; 1 problems, 0 notes; false"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			report, usesTLS := (&Scanner{Address: start(t, c.answers, nil), Timeout: 400 * time.Millisecond}).Scan()
			channels, logins := report.Version, []string{}
			for _, channel := range report.Channels {
				channels += " " + channel.Name + map[bool]string{true: "+", false: "-"}[channel.Unencrypted]
			}
			for _, login := range report.Logins {
				logins = append(logins, login.Name)
			}
			got := fmt.Sprintf("%s; %s %d; %d problems, %d notes; %v", channels, strings.Join(logins, ", "), report.RSAKeyBits, len(report.Problems), len(report.Notes), usesTLS)
			if got != c.want {
				t.Errorf("got  %s\nwant %s\n%q", got, c.want, report.Problems)
			}
		})
	}
}

// TestWithTLS: a TLS port is reported as TLS, and named if it is SPICE's.
func TestWithTLS(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	scan := func(address string) *netreport.Service {
		report := &netreport.Service{Protocol: Name, ProtocolName: Scanning{}.Service("")}
		Scanning{}.Scan(report, protocol.Target{Address: address, Host: "127.0.0.1", Timeout: time.Second})
		return report
	}
	for name, c := range map[string]struct {
		answers map[byte][]byte
		want    string // the name
		note    string
	}{
		"SPICE":        {map[byte][]byte{1: reply(answerOK, serverKey(), both)}, "SPICE (TLS)", "1024-bit RSA key"},
		"another kind": {nil, "TLS", "did not answer in SPICE"},
	} {
		report := scan(start(t, c.answers, config))
		if report.SPICE != nil || report.TLS == nil || report.Protocol != netreport.ProtocolTLS || report.ProtocolName != c.want || !strings.Contains(strings.Join(report.TLS.Notes, " "), c.note) {
			t.Errorf("%s: %+v", name, report)
		}
	}
	// Neither: what was seen without TLS is reported.
	if report := scan(start(t, nil, nil)); report.SPICE == nil || report.TLS != nil || report.SPICE.ServerDetected {
		t.Errorf("no SPICE at all: %+v", report)
	}
	if report := scan("127.0.0.1:1"); report.SPICE == nil || len(report.SPICE.Problems) != 1 {
		t.Errorf("nothing there: %+v", report)
	}
}

// FuzzReadAnswer: no answer makes the reading fail badly.
func FuzzReadAnswer(f *testing.F) {
	f.Add(reply(answerOK, serverKey(), both, 0))
	f.Add(reply(answerNeedsTLS, nil))
	f.Add([]byte("\x15\x03\x03\x00\x02\x02\x16"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := readAnswer(bytes.NewReader(data))
		if err == nil && !bytes.HasPrefix(data, []byte(magic)) {
			t.Errorf("% x is not SPICE", data)
		}
		if err != nil && !errors.Is(err, errTLS) && got != (answer{}) {
			t.Errorf("an error, and %+v", got)
		}
	})
}
