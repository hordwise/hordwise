package layout

// The tables of an SSH report. A server's report (the ssh subject) and a
// client's (listening mode) list the same things in the same order, so
// both draw them with these.

import (
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/data/report/sshreport"
	"github.com/dernspur/dernspur/internal/subject"
)

// The column names of the SSH tables that have no verdict column.
var sshFeatureColumns = []string{"NAME", "MEANING"}

// SSHKeyEstablishment writes the table of key exchange methods, with their
// verdicts from v.
func SSHKeyEstablishment(d subject.Drawing, algorithms []sshreport.AlgorithmReport, v *judgement.Report) {
	rows := [][]string{}
	for _, kex := range algorithms {
		rows = append(rows, []string{kex.Name, typeCell(strings.TrimSuffix(kex.Type, sshreport.ServerChoosesGroup)), kex.Description, d.VerdictCell(WithoutOwnName(v.Of(sshreport.PartKeyEstablishment, kex.Name), kex.Primitives))})
	}
	d.NamedTable(2, []string{"NAME", "TYPE", "ALGORITHM", d.VerdictColumn()}, rows)
}

// SSHSymmetric writes the ENCRYPTION and INTEGRITY (MAC) sections. An algorithm
// offered in one direction only says so after its description. Compression is only
// in the JSON and the CBOM: it is not cryptography, and has no verdict. The order, if
// not empty, is a sentence on what order each list is in.
func SSHSymmetric(d subject.Drawing, encryption, macs []sshreport.AlgorithmReport, v *judgement.Report, order string) {
	described := func(a sshreport.AlgorithmReport) string {
		if a.Direction != "" {
			return a.Description + " (" + a.Direction + ")"
		}
		return a.Description
	}

	section := func(title string, algorithms []sshreport.AlgorithmReport) {
		d.Section(title, "")
		if order != "" && len(algorithms) > 0 {
			d.Note(order)
		}
	}

	section("ENCRYPTION", encryption)
	rows := [][]string{}
	for _, a := range encryption {
		rows = append(rows, []string{a.Name, described(a), d.VerdictCell(v.Of(sshreport.PartEncryption, a.Name))})
	}
	d.NamedTable(2, []string{"NAME", "ALGORITHM", d.VerdictColumn()}, rows)

	section("INTEGRITY (MAC)", macs)
	rows = [][]string{}
	for _, a := range macs {
		rows = append(rows, []string{a.Name, described(a), d.VerdictCell(v.Of(sshreport.PartMAC, a.Name))})
	}
	d.NamedTable(2, []string{"NAME", "ALGORITHM", d.VerdictColumn()}, rows)

}

// SSHHostKeyAlgorithms writes the table of host key algorithms, with their
// verdicts from v.
func SSHHostKeyAlgorithms(d subject.Drawing, algorithms []sshreport.AlgorithmReport, v *judgement.Report) {
	rows := [][]string{}
	for _, algorithm := range algorithms {
		rows = append(rows, []string{algorithm.Name, algorithm.Description, d.VerdictCell(v.Of(sshreport.PartHostKeyAlgorithm, algorithm.Name))})
	}
	d.NamedTable(2, []string{"NAME", "ALGORITHM", d.VerdictColumn()}, rows)
}

// SSHFeatures writes the table of the protocol features the other side
// signalled in its key exchange list. Each has today's words for it, whatever words an
// older results file has.
func SSHFeatures(d subject.Drawing, markers []sshreport.AlgorithmReport) {
	rows := [][]string{}
	for _, marker := range markers {
		meaning, known := sshreport.ExtensionMarker(marker.Name)
		if !known {
			meaning = marker.Description
		}
		rows = append(rows, []string{marker.Name, meaning})
	}
	d.NamedTable(2, sshFeatureColumns, rows)
}
