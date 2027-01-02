package smb

import (
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/scan/protocol"
	smbsubject "github.com/hordwise/hordwise/internal/subject/smb"
	"github.com/hordwise/hordwise/internal/util/connect/connecttest"
)

// fileServer is a stand-in server, which follows these settings. Its lists are in its own order
// of preference, as Windows' are.
type fileServer struct {
	smb1     bool
	versions []uint16
	ciphers  []uint16
	signing  []uint16
	// noSigning leaves the signing context out of the reply (before Windows Server 2022).
	noSigning bool
	// hangsUp closes the connection where others refuse with an error.
	hangsUp bool
	// status refuses everything with this error.
	status uint32
}

// reply reads an offer as a server does, with code of its own, and answers it. nil hangs up.
func (s fileServer) reply(t *testing.T, m []byte) []byte {
	le := binary.LittleEndian
	refuse := func(status uint32) []byte {
		reply := append([]byte("\xfeSMB"), make([]byte, 69)...)
		le.PutUint32(reply[8:], status)
		return reply
	}
	if string(m[:4]) == "\xffSMB" {
		if !strings.HasSuffix(string(m), "\x0c\x00\x02NT LM 0.12\x00") || m[32] != 0 {
			t.Errorf("a wrong SMB 1 offer: % x", m)
		}
		if !s.smb1 {
			if s.hangsUp {
				return nil
			}
			return append(append([]byte("\xffSMB"), make([]byte, 28)...), 1, 0xff, 0xff, 0, 0)
		}
		return append(append([]byte("\xffSMB"), make([]byte, 28)...), 17, 0, 0, 3)
	}
	if s.status != 0 {
		return refuse(s.status)
	}

	offered := []uint16{}
	for i := range int(le.Uint16(m[66:])) {
		offered = append(offered, le.Uint16(m[100+2*i:]))
	}
	version := uint16(0)
	for _, v := range offered {
		if slices.Contains(s.versions, v) {
			version = max(version, v)
		}
	}
	if version == 0 {
		if s.hangsUp {
			return nil
		}
		return refuse(statusNotSupported)
	}
	reply := append([]byte("\xfeSMB"), make([]byte, 124)...)
	le.PutUint16(reply[64:], 65)
	le.PutUint16(reply[68:], version)
	if version == smb300 || version == smb302 {
		if slices.Contains(s.ciphers, 1) && le.Uint32(m[72:])&0x40 != 0 {
			le.PutUint32(reply[88:], 0x40)
		}
		return reply
	}
	if version != smb311 {
		return reply
	}

	// The contexts, each from a multiple of 8.
	at, hashed := int(le.Uint32(m[92:])), false
	contexts := 0
	add := func(kind uint16, data []byte) {
		for len(reply)%8 != 0 {
			reply = append(reply, 0)
		}
		if contexts == 0 {
			le.PutUint32(reply[124:], uint32(len(reply)))
		}
		contexts++
		reply = append(le.AppendUint16(le.AppendUint16(reply, kind), uint16(len(data))), 0, 0, 0, 0)
		reply = append(reply, data...)
	}
	choose := func(own, asked []uint16) (uint16, bool) {
		for _, id := range own {
			if slices.Contains(asked, id) {
				return id, true
			}
		}
		return 0, false
	}
	for range le.Uint16(m[96:]) {
		if at%8 != 0 {
			t.Errorf("a context starts at %d", at)
		}
		kind, length := le.Uint16(m[at:]), int(le.Uint16(m[at+2:]))
		data := m[at+8 : at+8+length]
		asked := []uint16{}
		if kind != 1 {
			for i := range int(le.Uint16(data)) {
				asked = append(asked, le.Uint16(data[2+2*i:]))
			}
		}
		switch kind {
		case 1:
			hashed = le.Uint16(data[4:]) == 1 && length == 6+32
			add(1, data)
		case 2:
			id, _ := choose(s.ciphers, asked) // 0 says that there is none
			add(2, le.AppendUint16([]byte{1, 0}, id))
		case 8:
			if s.noSigning {
				continue
			}
			id, found := choose(s.signing, asked)
			if !found {
				id = 1 // as Windows does
			}
			add(8, le.AppendUint16([]byte{1, 0}, id))
		}
		at += 8 + length
		for at%8 != 0 {
			at++
		}
	}
	if !hashed {
		t.Error("an offer without its hash")
	}
	le.PutUint16(reply[70:], uint16(contexts))
	return reply
}

// start runs the server, and gives its address and a count of the connections.
func (s fileServer) start(t *testing.T) (string, *atomic.Int32) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	count, done := new(atomic.Int32), make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			if message, err := receive(conn); err == nil {
				if reply := s.reply(t, message); reply != nil {
					_ = send(conn, reply)
				}
			}
			conn.Close()
		}
	}()
	t.Cleanup(func() { listener.Close(); <-done })
	return listener.Addr().String(), count
}

// said is a report in one line.
func said(r *smbreport.Report) string {
	text := ""
	for _, v := range r.Versions {
		text += strings.TrimPrefix(v.Name, "SMB ") + " (" + strings.Join(v.Primitives, " ") + "), "
	}
	for _, c := range r.Ciphers {
		text += strings.TrimPrefix(c.Name, "AES-") + " "
	}
	return strings.TrimSpace(text)
}

// TestScan has servers set as real ones were when they were tried (Windows Server 2016 to the 2028
// preview, and Samba), and the answers that those gave.
func TestScan(t *testing.T) {
	t.Parallel()
	every := []uint16{smb202, smb210, smb300, smb302, smb311}
	for name, c := range map[string]struct {
		server fileServer
		want   string
	}{
		"Server 2022": {fileServer{versions: every, ciphers: []uint16{2, 1, 4, 3}, signing: []uint16{2, 1, 0}, hangsUp: true},
			"3.1.1 (AES-GMAC AES-CMAC HMAC-SHA-256), 3.0 (AES-CMAC), 2.0 and 2.1 (HMAC-SHA-256), 128-GCM 128-CCM 256-GCM 256-CCM"},
		"Server 2016": {fileServer{smb1: true, versions: every, ciphers: []uint16{2, 1}, noSigning: true},
			"3.1.1 (AES-CMAC), 3.0 (AES-CMAC), 2.0 and 2.1 (HMAC-SHA-256), 1 (MD5), 128-GCM 128-CCM"},
		"Samba": {fileServer{versions: every, ciphers: []uint16{2, 1, 4, 3}, signing: []uint16{1, 0}},
			"3.1.1 (AES-CMAC HMAC-SHA-256), 3.0 (AES-CMAC), 2.0 and 2.1 (HMAC-SHA-256), 128-GCM 128-CCM 256-GCM 256-CCM"},
		"Samba, strict":             {fileServer{versions: []uint16{smb311}, ciphers: []uint16{4}, signing: []uint16{1, 0}}, "3.1.1 (AES-CMAC HMAC-SHA-256), 256-GCM"},
		"Samba, without encryption": {fileServer{versions: every, signing: []uint16{1}}, "3.1.1 (AES-CMAC), 3.0 (AES-CMAC), 2.0 and 2.1 (HMAC-SHA-256),"},
		"up to 3.0.2":               {fileServer{versions: every[:4], ciphers: []uint16{1}}, "3.0 (AES-CMAC), 2.0 and 2.1 (HMAC-SHA-256), 128-CCM"},
		"SMB 1 alone":               {fileServer{smb1: true, hangsUp: true}, "1 (MD5),"},
	} {
		address, count := c.server.start(t)
		report := (&Scanner{Address: address}).Scan()
		if got := said(report); got != c.want || !report.ServerDetected || len(report.Problems) > 0 || report.Incomplete != nil || len(report.Notes) != 1 {
			t.Errorf("%s:\n got %s\nwant %s\n%+v", name, got, c.want, report)
		}
		if count.Load() > 12 {
			t.Errorf("%s: %d connections", name, count.Load())
		}
	}
}

// TestNotRead: a server that says too little is never said to accept nothing, and the report says
// why.
func TestNotRead(t *testing.T) {
	t.Parallel()
	short := func(text string) string {
		return string(binary.BigEndian.AppendUint32(nil, uint32(len(text)))) + text
	}
	refusing, _ := fileServer{status: 0xC0000017, hangsUp: true}.start(t) // Samba in FIPS mode
	for name, c := range map[string]struct {
		scanner  Scanner
		detected bool
		problem  string
	}{
		"cannot connect":      {Scanner{Via: &connecttest.Server{}}, false, connecttest.ErrDial.Error()},
		"cannot send":         {Scanner{Via: &connecttest.Server{Says: []string{""}, Writes: -1}}, false, connecttest.ErrWrite.Error()},
		"hangs up":            {Scanner{Via: &connecttest.Server{Says: []string{""}}}, false, "it closed the connection"},
		"another protocol":    {Scanner{Via: &connecttest.Server{Says: []string{"SSH-2.0-x\r\n"}}}, false, "not an SMB message"},
		"another, in a frame": {Scanner{Via: &connecttest.Server{Says: []string{short("hello, this is not SMB")}}}, false, "not an SMB message"},
		"cut short":           {Scanner{Via: &connecttest.Server{Says: []string{short("\xfeSMB")}}}, true, "not complete"},
		"refuses it all":      {Scanner{Address: refusing}, true, "0xC0000017"},
	} {
		report := &netreport.Service{SMB: c.scanner.Scan()}
		if got := report.SMB; got.ServerDetected != c.detected || !strings.Contains(strings.Join(got.Problems, "\n"), c.problem) || said(got) != "" || len(got.Problems) != 1 {
			t.Errorf("%s: %+v", name, got)
		}
		if len(report.Incomplete()) == 0 {
			t.Errorf("%s: not said to be incomplete", name)
		}
		if got := (smbsubject.Server{}).Summary(report); got.KeyEstablishment.State != judgement.Unknown || got.Status.State != judgement.Unknown {
			t.Errorf("%s: %+v", name, got)
		}
		if got := (smbsubject.Server{}).Readiness(report); got.Answer != machinereport.ReadyUnknown {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestAnswer: once read, the question of key establishment does not arise.
func TestAnswer(t *testing.T) {
	t.Parallel()
	address, _ := fileServer{versions: []uint16{smb311}, ciphers: []uint16{4}, signing: []uint16{1}}.start(t)
	report := &netreport.Service{}
	Scanning{}.Scan(report, protocol.Target{Address: address, Timeout: 5 * time.Second})
	if got := (smbsubject.Server{}).Summary(report); got.KeyEstablishment.State != judgement.NotApplicable || got.Status.State != judgement.NotApplicable || got.Authentication.State != "" {
		t.Errorf("%+v", got)
	}
	if got := (smbsubject.Server{}).Readiness(report); got.Answer != machinereport.ReadyNotApplicable {
		t.Errorf("%+v", got)
	}
}

// FuzzReply: whatever a server sends, reading it ends, and names nothing that was not there.
func FuzzReply(f *testing.F) {
	full := fileServer{versions: []uint16{smb311}, ciphers: []uint16{4}, signing: []uint16{1}}
	f.Add(full.reply(&testing.T{}, offer{versions: []uint16{smb311}, ciphers: []uint16{4}, signing: []uint16{1}}.message()))
	f.Add(fileServer{smb1: true}.reply(&testing.T{}, message1()))
	f.Add([]byte("\xfeSMB"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if got, err := readAnswer(data); err != nil && got != (answer{}) {
			t.Errorf("an error and an answer: %+v", got)
		}
		_, _ = readAnswer1(data)
	})
}
