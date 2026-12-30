package tlsscan

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dernspur/dernspur/internal/data/report/coverage"
	"github.com/dernspur/dernspur/internal/scan/protocols/starttls"
)

// TestWhyTLSNeverStarts: a server that says why it will not start TLS is asked no
// more, and that is the report's only problem. That it has no TLS is an answer, so
// the scan is complete. (It runs alone, as it changes busyRetryDelays.)
func TestWhyTLSNeverStarts(t *testing.T) {
	usual := busyRetryDelays
	t.Cleanup(func() { busyRetryDelays = usual })
	busyRetryDelays = nil
	port := startTestServer(t, testServerConfig(t))

	for _, test := range []struct {
		err        error
		want       string
		incomplete []string
	}{
		{fmt.Errorf("smtp STARTTLS: %w", starttls.ErrNoTLS), "the server does not offer TLS on this port. Anyone who can see the traffic can read it, unless something else protects it, such as a VPN", nil},
		{fmt.Errorf("smtp STARTTLS: greeting: %w: \"421 later\"", starttls.ErrServerBusy), "the server is busy, and asked Dernspur to try again later: \"421 later\"", []string{coverage.NoHandshake}},
		{fmt.Errorf("rdp STARTTLS: %w", starttls.ErrNoCertificate), "the server has no certificate for TLS", []string{coverage.NoHandshake}},
		{fmt.Errorf("mysql STARTTLS: %w (error 1130): Host 'a'", starttls.ErrNotAllowed), "the server does not allow connections from the scanning machine (error 1130): Host 'a'", []string{coverage.NoHandshake}},
		{fmt.Errorf("xmpp STARTTLS: %w. Scan by host name", starttls.ErrNeedsDomain), "XMPP needs a domain name. Scan by host name", []string{coverage.NoHandshake}},
	} {
		calls := 0
		s := &Scanner{Address: "127.0.0.1:" + port, Timeout: 2 * time.Second, Prepare: func(net.Conn) (net.Conn, error) {
			calls++
			return nil, test.err
		}}
		report := s.Scan()
		if calls != 1 || !slices.Equal(report.Problems, []string{test.want}) || !slices.Equal(report.Incomplete, test.incomplete) ||
			!errors.Is(test.err, starttls.ErrNoTLS) && (report.WhyNoTLSYet() == "" || !strings.HasPrefix(test.want, report.WhyNoTLSYet())) {
			t.Errorf("%v: %d calls, problems %q, incomplete %q", test.err, calls, report.Problems, report.Incomplete)
		}
		// Nothing was tested, and the notes about what a scan tests do not apply.
		if len(report.Notes) != 0 {
			t.Errorf("%v: notes %q, want none", test.err, report.Notes)
		}
	}
}

// TestNoTLSOnlyAtFirst: a server that has let TLS start is not said to have none,
// whatever it answers later.
func TestNoTLSOnlyAtFirst(t *testing.T) {
	port := startTestServer(t, testServerConfig(t))
	calls := 0
	s := &Scanner{Address: "127.0.0.1:" + port, Timeout: 2 * time.Second, Prepare: func(conn net.Conn) (net.Conn, error) {
		if calls++; calls == 1 {
			return conn, nil
		}
		return nil, fmt.Errorf("smtp STARTTLS: %w", starttls.ErrNoTLS)
	}}
	if report := s.Scan(); report.OffersNoTLS() || calls < 3 {
		t.Errorf("%d calls, problems %q", calls, report.Problems)
	}
}
