package layout

// The tables of an OpenSSH settings section of the host report. The
// machine's SSH server and its SSH client list the same kinds of things (the
// ciphers and MACs a file allows, the certificate authorities it trusts), so
// both draw them with these.

import (
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/opensshreport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/subject"
)

// NotSet is a setting's value where the file does not have it. program is "sshd" or "ssh".
func NotSet(program string) string {
	return "not set, which means that " + program + " uses its own default"
}

// NotKnown is a setting's value where a file that may have it could not be read.
func NotKnown(unreadable string) string {
	return "not known, as Hordwise could not read " + unreadable
}

// SymmetricSettingRows are the Ciphers and MACs rows of an SSH server's or
// client's settings table (SettingsTable). program is "sshd" or "ssh", for "not set".
// unreadable is a settings file that could not be read, "" if there is none: a setting
// that was not found may then be there.
func SymmetricSettingRows(ciphers, ciphersSetIn, macs, macsSetIn, program, unreadable string) [][]string {
	rows := [][]string{{"Ciphers", ciphers, ciphersSetIn}, {"MACs", macs, macsSetIn}}
	for _, row := range rows {
		switch {
		case row[1] != "":
		case unreadable != "":
			row[1] = NotKnown(unreadable)
		default:
			row[1] = NotSet(program)
		}
	}
	return rows
}

// SettingsTable writes the settings of an SSH server or client. A row is the setting's
// name, its value and the file it is set in.
func SettingsTable(d subject.Drawing, rows [][]string) {
	shown := [][]string{}
	for _, row := range rows {
		shown = append(shown, []string{row[0], settingValue(d, row[0], row[1]), row[2]})
	}
	d.NamedTable(4, []string{"SETTING", "VALUE", "SET IN"}, shown)
}

// settingValue is a value as it is shown: a list of algorithms has a space after each
// comma, and a long one opens in a pop-up on a web page. What the report adds after a list
// ("(a `Match` block sets it ...)") stays beside it. The commas of AuthenticationMethods
// join the steps of one way to log in, so that value is left as it is written.
func settingValue(d subject.Drawing, name, value string) string {
	list, rest, more := strings.Cut(value, " ")
	if !strings.Contains(list, ",") || name == "AuthenticationMethods" {
		return value
	}
	names := strings.Split(list, ",")
	list = d.LongList(strconv.Itoa(len(names))+" algorithms", names)
	if more {
		return list + " " + rest
	}
	return list
}

// AlgorithmsTitle heads the table of the algorithms that the settings allow. It holds
// only ciphers and MACs unless the file itself sets key establishment methods or
// signature algorithms (several), which the crypto policy's lists otherwise cover.
func AlgorithmsTitle(several bool) string {
	if several {
		return "Algorithms that these settings allow"
	}
	return "Ciphers and MACs"
}

// TypeKeyEstablishment is a key establishment method in the TYPE column of that table.
const TypeKeyEstablishment = "key establishment"

// SettingAlgorithms writes that table: a row is a name, its type and its verdict. note
// says what the table leaves out, if anything.
func SettingAlgorithms(d subject.Drawing, title, note string, rows [][]string) {
	if len(rows) == 0 {
		return
	}
	d.Subheading(title)
	if note != "" {
		d.NoteAt(4, note)
	}
	d.NamedTable(4, []string{"NAME", "TYPE", d.VerdictColumn()}, rows)
}

// SymmetricRows are the algorithm table's rows for the ciphers and MACs a
// setting allows, with their verdicts from v.
func SymmetricRows(d subject.Drawing, v *judgement.Report, cipherPart string, ciphers []settingreport.Algorithm, macPart string, macs []settingreport.Algorithm) [][]string {
	rows := [][]string{}
	for _, a := range ciphers {
		rows = append(rows, []string{a.Name, "cipher", d.VerdictCell(v.Of(cipherPart, a.Name))})
	}
	for _, a := range macs {
		rows = append(rows, []string{a.Name, "MAC", d.VerdictCell(v.Of(macPart, a.Name))})
	}
	return rows
}

// AuthorityKeys lists the certificate authority keys a server or client
// trusts, each with its classification. With no heading, the caller has
// written one of its own (a part heading), and the table goes under it.
func AuthorityKeys(d subject.Drawing, heading string, keys []opensshreport.AuthorityKey, v *judgement.Report, part string) {
	if len(keys) == 0 {
		return
	}
	tableAt := 4
	if heading != "" {
		d.Label(4, heading)
		tableAt = 6
	}
	rows := [][]string{}
	for _, key := range keys {
		if key.Note != "" {
			rows = append(rows, []string{key.File, key.Note})
			continue
		}
		who := key.Hosts
		if who == "" {
			who = "(any user)"
		}
		rows = append(rows, []string{who, certinfo.KeyText(key.Kind, int(key.Bits), key.Curve) + ", " + key.SHA256Fingerprint,
			d.VerdictCell(v.Of(part, opensshreport.AuthorityItem(key.File, certinfo.KeyText(key.Kind, int(key.Bits), key.Curve))))})
	}
	d.NamedTable(tableAt, []string{"FOR", "KEY", d.VerdictColumn()}, rows)
}
