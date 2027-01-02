package tlsscan

import (
	"crypto/elliptic"
	"slices"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
)

// ssl30Of gives what the report says of SSL 3.0, nil if it says nothing. It comes first, as the oldest.
func ssl30Of(t *testing.T, report *tlsreport.Report) *tlsreport.VersionReport {
	t.Helper()
	for i := range report.ProtocolVersions {
		if report.ProtocolVersions[i].Version == "SSL 3.0" {
			if i != 0 {
				t.Errorf("SSL 3.0 is number %d of the versions", i)
			}
			return &report.ProtocolVersions[i]
		}
	}
	return nil
}

// TestSSL30: a server with TLS that accepts SSL 3.0 too, and one that does not.
func TestSSL30(t *testing.T) {
	t.Parallel()
	for _, accepts := range []bool{true, false} {
		server := oldServer(t)
		if accepts {
			server.versions = append(server.versions, tlsreport.VersionSSL30)
		}
		report := server.scan(t)
		answer := ssl30Of(t, report)
		if answer == nil || answer.Supported != accepts || answer.Unanswered || !slices.Equal(answer.Primitives, []string{"SSL-3.0"}) {
			t.Errorf("accepts %v: %+v", accepts, answer)
		}
		if hasNote(report, ssl3AcceptedNote) != accepts || !hasNote(report, ssl2Note) || hasNote(report, ssl2And3Note) {
			t.Errorf("accepts %v: notes %q", accepts, report.Notes)
		}
		// The rest of the report is as it was, and no cipher suites are claimed for SSL 3.0.
		if len(report.CipherSuites) != 2 || hasProblem(report, "SSL") || len(report.Incomplete) != 0 {
			t.Errorf("accepts %v: %+v, problems %q", accepts, report.CipherSuites, report.Problems)
		}
	}
}

// TestOnlySSL30: a server that has nothing else is not one that "did not accept any TLS handshake".
// Its certificate comes from the SSL 3.0 handshake.
func TestOnlySSL30(t *testing.T) {
	t.Parallel()
	server := oldServer(t)
	server.versions = []uint16{tlsreport.VersionSSL30}
	server.suites = []uint16{0x0035}
	server.chain = [][]byte{issue(t, "old.test", newTestKey(t, elliptic.P256()), false, nil, nil).Raw}
	report := server.scan(t)
	if answer := ssl30Of(t, report); answer == nil || !answer.Supported {
		t.Errorf("got %+v", answer)
	}
	if len(report.Problems) != 0 || slices.Contains(report.Incomplete, coverage.NoHandshake) {
		t.Errorf("problems %q, incomplete %q", report.Problems, report.Incomplete)
	}
	if len(report.Certificates) != 1 || !slices.Equal(report.Certificates[0].SeenDuring, []string{"SSL 3.0 handshake"}) {
		t.Errorf("certificates %+v", report.Certificates)
	}
}

// TestSSL30Unanswered: silence is not called a refusal, and does not make the scan incomplete.
func TestSSL30Unanswered(t *testing.T) {
	t.Parallel()
	server := oldServer(t)
	server.quiet = func(offer *clientOffer) bool { return offer.version == tlsreport.VersionSSL30 }
	server.change = func(s *Scanner) { s.Timeout = 300 * time.Millisecond }
	report := server.scan(t)
	if answer := ssl30Of(t, report); answer == nil || answer.Supported || !answer.Unanswered {
		t.Errorf("got %+v", answer)
	}
	if !hasNote(report, ssl3SilentNote) || hasProblem(report, "offer") || len(report.Incomplete) != 0 {
		t.Errorf("notes %q, problems %q, incomplete %q", report.Notes, report.Problems, report.Incomplete)
	}
}

// TestSSL30NotAsked: OpenVPN and DTLS have no such version, and a server that stopped the scan is left alone.
func TestSSL30NotAsked(t *testing.T) {
	for name, s := range map[string]*Scanner{
		"DTLS": {Datagram: true}, "blocked": {blocked: errTurnedAway}, "plain text": {plainText: true},
	} {
		if s.canTestSSL30() {
			t.Errorf("%s: asked", name)
		}
	}
	if !(&Scanner{}).canTestSSL30() {
		t.Error("an ordinary server is not asked")
	}
	report := &tlsreport.Report{}
	if reportSSL30(report, nil); len(report.ProtocolVersions) != 0 || !hasNote(report, ssl2And3Note) {
		t.Errorf("got %+v", report)
	}
}

// TestSSL30ClientHello: no extensions, not even an empty list, and the record says SSL 3.0 too.
func TestSSL30ClientHello(t *testing.T) {
	hello := buildClientHello(clientHelloOptions{Version: tlsreport.VersionSSL30, CipherSuites: []uint16{0x002F}, ServerName: "old.test"})
	// Record header 5, message header 4, version 2, random 32, session id 33, suites 4, compression 2.
	if len(hello) != 82 || hello[1] != 3 || hello[2] != 0 || hello[9] != 3 || hello[10] != 0 {
		t.Errorf("%d bytes: % x", len(hello), hello[:min(len(hello), 12)])
	}
}
