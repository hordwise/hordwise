package netreport

import "github.com/hordwise/hordwise/internal/data/report/coverage"

// Incomplete gives the words (package coverage) for what the scan could not cover, in every
// part that the report has. A redirect's report and a QUIC scan's have their own.
func (s *Service) Incomplete() []string {
	var words []string
	add := func(of []string) { words = coverage.Add(words, of...) }
	if s.VNC != nil {
		add(s.VNC.Incomplete)
	}
	if s.MSSQLStrict != nil {
		add(s.MSSQLStrict.Incomplete)
	}
	if s.TLS != nil {
		add(s.TLS.Incomplete)
	}
	if s.SSH != nil {
		add(s.SSH.Incomplete)
	}
	if s.IKE != nil {
		add(s.IKE.Incomplete)
	}
	if s.Oracle != nil {
		add(s.Oracle.Incomplete)
	}
	if s.PPTP != nil {
		add(s.PPTP.Incomplete)
	}
	if s.SMB != nil {
		add(s.SMB.Incomplete)
	}
	if s.RDP != nil {
		add(s.RDP.Incomplete)
	}
	if s.SPICE != nil {
		add(s.SPICE.Incomplete)
	}
	if s.RustDesk != nil {
		add(s.RustDesk.Incomplete)
	}
	if s.Citrix != nil {
		add(s.Citrix.Incomplete)
	}
	return words
}

// AllProblems is everything that went wrong while reading the client: what is not of one
// part, and then the problems of each part that the report has.
func (c *Client) AllProblems() []string {
	problems := append([]string{}, c.Problems...)
	if c.TLS != nil {
		problems = append(problems, c.TLS.Problems...)
	}
	if c.SSH != nil {
		problems = append(problems, c.SSH.Problems...)
	}
	if c.IKE != nil {
		problems = append(problems, c.IKE.Problems...)
	}
	return problems
}
