package output

// This file writes the text form of a client report, from listening mode
// (dernspur listen). It uses the same layout helpers as the server
// reports in text.go.

import (
	"io"
	"net"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/netreport"
	"github.com/dernspur/dernspur/internal/data/report/sshreport"
	"github.com/dernspur/dernspur/internal/subject"
)

// WriteClientText writes one client report as plain text.
func WriteClientText(subjects subject.Set, w io.Writer, report *netreport.Client) error {
	return writeClient(w, report, &document{subjects: subjects})
}

// WriteClientMarkdown writes one client report as Markdown.
func WriteClientMarkdown(subjects subject.Set, w io.Writer, report *netreport.Client) error {
	return writeClient(w, report, &document{subjects: subjects, markdown: true})
}

// WriteClientHTML writes one client report as a web page.
func WriteClientHTML(subjects subject.Set, w io.Writer, report *netreport.Client) error {
	return writeClient(w, report, &document{subjects: subjects, html: true})
}

// writeClient writes one client report into doc, which says whether it is to
// be plain text, Markdown or a web page.
func writeClient(w io.Writer, report *netreport.Client, doc *document) error {
	text := *doc
	writeClientReport(&text, report)
	return writeOut(w, &text)
}

// writeClientReport writes one client's report into a document: on its
// own (writeClient), or as one of several (combined.go).
func writeClientReport(text *document, report *netreport.Client) {
	title(text, "DERNSPUR CLIENT REPORT")
	writeHeader(text, [][]string{
		{"Client:", report.Client.IPAddress},
		{"Client's port:", clientPort(report)},
		{"Listening on:", listeningOn(report.ListeningOn)},
		{"Protocol:", clientProtocolText(report)},
		{"Detection:", report.ProtocolDetection},
		{"Connected:", report.ConnectedAt.Format("2006-01-02 15:04:05 MST")},
		{policyLabel, policyText(clientVerdicts(report).Policy)},
		{notTrustedLabel, notTrustedText(report.Trust)},
	}, []headline{{"Client:", ""}, {"Protocol:", ""}, {"Connected:", "connected "}}, "Client details")

	// The protocols that are subjects draw themselves.
	v := clientVerdicts(report)
	drawn := false
	for _, s := range text.subjects.Clients {
		if s.Present(report) {
			s.Draw(report, v.Of(s.Name()), drawing{text})
			drawn = true
			break
		}
	}
	if !drawn {
		// The client could not be read at all. The answers do not say why, as the
		// problem does so just below them.
		summary := clientSummary(text.subjects, report)
		summary.KeyEstablishment.Reason = ""
		summaryLines(text, summary)
		writeTranscript(text, report)
		writeList(text, "PROBLEMS", "", scanSentences(report.Problems))
	}
}

// temporaryPorts is where the ports start that an operating system picks from for a
// connection to somewhere else (FreeBSD's start lowest, at 10000).
const temporaryPorts = 10000

// clientPort is the port the client connected from. That is rarely worth remembering,
// so it says so, except for a client with a port of its own, such as IKE's 500.
func clientPort(report *netreport.Client) string {
	port := report.Client.Port
	if port < temporaryPorts {
		return port.String()
	}
	return port.String() + " (temporary, and usually different for each connection)"
}

// listeningOn words the address that Dernspur listened on: "127.0.0.1 port 8443".
func listeningOn(address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		return "port " + port + " on all addresses"
	}
	return host + " port " + port
}

// clientProtocol names the client's protocol, and says more about it if there
// is more to say: "SSH", or "TLS" with "after SMTP STARTTLS".
func clientProtocol(report *netreport.Client) (name, detail string) {
	switch {
	case report.StartTLS != "" && report.Protocol != "":
		return strings.ToUpper(report.Protocol), "after " + netreport.ProtocolLabel(report.StartTLS) + " STARTTLS"
	case report.StartTLS != "":
		return netreport.ProtocolLabel(report.StartTLS) + " STARTTLS", "TLS not reached"
	}
	if report.SSH != nil && netreport.IsGuess(report.ProtocolDetection) && sshreport.SentNothing(report.SSH) {
		detail = "guessed, as it sent nothing"
	}
	return noneIfEmpty(netreport.ProtocolLabel(report.Protocol)), detail
}

// clientProtocolText is clientProtocol as one text: "TLS (after SMTP
// STARTTLS)".
func clientProtocolText(report *netreport.Client) string {
	name, detail := clientProtocol(report)
	return withReason(name, detail)
}

// withReason adds a reason in brackets, if there is one.
func withReason(text, reason string) string {
	if reason == "" {
		return text
	}
	return text + " (" + reason + ")"
}

// writeTranscript writes, for a STARTTLS client, what was said before TLS
// started. It is particular to the protocol, so it comes after the detail
// sections, just before NOTES.
func writeTranscript(text *document, report *netreport.Client) {
	if len(report.StartTLSTranscript) == 0 {
		return
	}
	section(text, "CONVERSATION BEFORE TLS ("+report.BeforeTLS()+")")
	for _, said := range report.StartTLSTranscript {
		line(text, 2, said)
	}
}
