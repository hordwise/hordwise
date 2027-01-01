package output

// This file lays the readiness report out as CSV, one line per server,
// machine, client or failed target, for a spreadsheet. It is read by people, so the
// answers are in the words of the readable reports ("ready", "not ready":
// machinereport.AnswerWord), not the JSON's short values.

import (
	"encoding/csv"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/judge/estate"
)

// WriteReadinessCSV writes the readiness report as CSV.
func WriteReadinessCSV(w io.Writer, report *estate.Report) error {
	// A byte order mark first: without it Excel reads the file as the
	// local code page and garbles any name that is not plain ASCII.
	if _, err := io.WriteString(w, "\uFEFF"); err != nil {
		return err
	}
	out := csv.NewWriter(w)
	write := func(cells ...string) {
		for i := range cells {
			// No control codes, then no formula: trimmed first, so that a
			// removed code cannot leave a space in front of an "=".
			cells[i] = safeCell(strings.TrimSpace(oneLine(cells[i])))
		}
		out.Write(cells) // any error is returned by out.Error below
	}
	header := []string{"kind", "answer", "name", "site", "protocol_name", "operating_system", "machine", "tls", "ssh", "data_at_rest", "reasons", "runs_on", "runs_on_answer", "serves", "checked", "tpm", "certificates", "certificate_lines", "vpn", "key_establishment", "authentication", "pq_readiness", "asked_for"}
	// A check added later gets a column of its own at the end, so that the
	// columns programs already read stay where they are.
	added := []string{}
	for _, own := range report.Answers {
		if own.Protocol != machinereport.AnswerVPN && own.Protocol != machinereport.AnswerDisk {
			added = append(added, own.Protocol)
			header = append(header, strings.ReplaceAll(strings.ToLower(own.Label), " ", "_"))
		}
	}
	for _, own := range report.Proof { // the certificates have a column above
		if own.Protocol != machinereport.AnswerCertificate {
			added = append(added, own.Protocol)
			header = append(header, strings.ReplaceAll(strings.ToLower(own.Label), " ", "_"))
		}
	}
	write(header...)
	rows := func(kind string, items []estate.Item) {
		for _, item := range items {
			cells := []string{kind, answerCell(item.Answer), item.Name, item.Site, item.ProtocolName, item.OperatingSystem, item.Machine, answerCell(item.AnswerFor(machinereport.AnswerTLS)), answerCell(item.AnswerFor(machinereport.AnswerSSH)), answerCell(item.AnswerFor(machinereport.AnswerDisk)),
				withAuthentication(onOneLine(item.Reasons), item), item.RunsOn, answerCell(item.RunsOnAnswer),
				strings.Join(item.Serves, "; "), item.Checked.Format("2006-01-02T15:04:05Z07:00"), item.TPM,
				answerCell(item.AnswerFor(machinereport.AnswerCertificate)), onOneLine(item.CertificateLines), vpnCell(item),
				item.KeyEstablishment(), item.Proof(), item.Overall(), item.AskedFor}
			for _, protocol := range added {
				cells = append(cells, answerCell(item.AnswerFor(protocol)))
			}
			write(cells...)
		}
	}
	rows("service", report.Services)
	rows("machine", report.Machines)
	rows("client", report.Clients)
	rows("image", report.Images)
	// A target that could not be scanned has only a kind, an answer and a
	// name. Its other cells are empty, as many as the header has columns,
	// so every row has the same number of cells (which strict CSV readers
	// require).
	for _, target := range report.NotScanned {
		row := make([]string, len(header))
		row[0], row[1], row[2] = "not scanned", answerCell(estate.Unknown), target
		write(row...)
	}
	out.Flush()
	return out.Error()
}

// answerCell is an answer in the readable reports' words; an empty answer (not
// applicable) stays empty.
func answerCell(answer string) string {
	if answer == "" {
		return ""
	}
	return machinereport.AnswerWord(answer)
}

// vpnCell is a machine's answer about its VPN, or that the scan could not look for one.
func vpnCell(item estate.Item) string {
	if slices.Contains(item.NotChecked, machinereport.AnswerVPN) {
		return notCheckedWord
	}
	return answerCell(item.AnswerFor(machinereport.AnswerVPN))
}

// safeCell stops a spreadsheet treating a cell as a formula. Much of the
// text comes from the machines scanned (banners, server names), and a cell
// starting with = + - or @ would be run when the file is opened. The same goes for
// what follows a semicolon or a tab: a spreadsheet may part the cells there, as Excel
// does with a semicolon in much of Europe.
func safeCell(text string) string {
	return formulaStart.ReplaceAllString(text, "$1'$2")
}

// formulaStart finds what a spreadsheet takes for the start of a formula, the wide forms
// of the characters too, as Excel does in Japanese.
var formulaStart = regexp.MustCompile("(^|[;\t\r\n] *)([=+\\-@\t\r＝＋－＠])")

// onOneLine is a list of reasons or certificates in one cell.
func onOneLine(lines []estate.Line) string {
	texts := make([]string, len(lines))
	for i, line := range lines {
		texts[i] = line.String()
	}
	return strings.Join(texts, "; ")
}
