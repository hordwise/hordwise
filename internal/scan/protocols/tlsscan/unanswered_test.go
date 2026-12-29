package tlsscan

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/tlsreport"
	"github.com/dernspur/dernspur/internal/judge/tlsanswer"
)

// startFlakyServer answers TLS on its first "answerFirst" connections and
// then takes every connection and says nothing, as an overloaded server or
// one that limits a client's connections does.
func startFlakyServer(t *testing.T, config *tls.Config, answerFirst int) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for number := 1; ; number++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(number int) {
				defer conn.Close()
				if number <= answerFirst {
					_ = tls.Server(conn, config).Handshake()
					return
				}
				time.Sleep(2 * time.Second) // never answers
			}(number)
		}
	}()
	return listener.Addr().String()
}

// A server that answers the TLS versions and then goes quiet must not read
// "no post-quantum key exchange": the groups were never answered, so the
// answer is unknown, and the report says why.
func TestScanServerGoingQuietIsUnknown(t *testing.T) {
	address := startFlakyServer(t, testServerConfig(t), 4)
	report := (&Scanner{Address: address, Host: "localhost", Timeout: 200 * time.Millisecond}).Scan()
	found := false
	for _, problem := range report.Problems {
		found = found || strings.HasPrefix(problem, tlsreport.UnansweredPostQuantum)
	}
	if !found {
		t.Fatalf("no problem about unanswered offers: %v", report.Problems)
	}
	if answer := tlsanswer.Answer(judgement.Trust{}, report); answer.Answer != machinereport.ReadyUnknown {
		t.Errorf("answer %q (%s), want unknown", answer.Answer, answer.Why)
	}
}

// A server that answers everything, and one that refuses with an alert, are
// not flagged: only silence after answers is.
func TestScanNormalServerIsNotFlagged(t *testing.T) {
	address := startFlakyServer(t, testServerConfig(t), 1<<30)
	report := (&Scanner{Address: address, Host: "localhost", Timeout: 2 * time.Second}).Scan()
	for _, problem := range report.Problems {
		if strings.HasPrefix(problem, tlsreport.UnansweredPostQuantum) {
			t.Errorf("flagged: %s", problem)
		}
	}
	if len(report.KeyEstablishment.TLS13Groups) == 0 {
		t.Error("no groups found")
	}
}
