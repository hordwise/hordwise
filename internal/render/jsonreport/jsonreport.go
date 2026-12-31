// Package jsonreport writes Hordwise's JSON report.
//
// A report is a record exactly as the results file holds it (package
// results), with one block added: "judged", which has everything Hordwise
// works out from the record rather than sees. There is then one shape to
// learn, one format number and one schema (docs/schema/record.schema.json)
// for both, and a program that reads one can read the other.
//
// A record in a results file never has the block: what it holds must not
// depend on the policy, or on the rules of the version that wrote it.
//
// One report is indented. Several are JSON Lines, one report to a line, so
// that a reader can take them one at a time.
package jsonreport

import (
	"encoding/json"
	"io"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/policyinfo"
	"github.com/hordwise/hordwise/internal/data/results"
	"github.com/hordwise/hordwise/internal/judge/estate"
	"github.com/hordwise/hordwise/internal/judge/hostanswer"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/util/emptylists"
	"github.com/hordwise/hordwise/internal/util/version"
)

// Document is one JSON report.
type Document struct {
	results.Record

	// Judged is what was worked out from the record. nil for a target that
	// could not be scanned, about which there is nothing to say.
	Judged *Judged `json:"judged,omitempty"`

	// Readiness is the overview of a whole results file, for a document of
	// the kind results.KindReadiness, which holds nothing else.
	Readiness *estate.Report `json:"readiness_report,omitempty"`
}

// Judged is what Hordwise says about one record.
type Judged struct {
	// HordwiseVersion is the version that judged, whose rules these are.
	// The record says which version scanned.
	HordwiseVersion string `json:"hordwise_version"`

	// Policy is the security policy the verdicts come from. The rules of the
	// summary and the readiness are Hordwise's own, and the policy can only
	// make them stricter, by what its DoNotTrust lists.
	Policy *policyinfo.Info `json:"policy"`

	// Summary is the three lines that head a readable report.
	Summary judgement.Summary `json:"summary"`

	// Verdicts are the policy's, by the name of the subject they are about:
	// a protocol for a server or client, a topic for a machine.
	Verdicts map[string]*judgement.Report `json:"verdicts"`

	// Readiness says whether each piece of a machine's software can use
	// post-quantum cryptography. nil for a server or client.
	Readiness *machinereport.PQReadiness `json:"readiness,omitempty"`

	// Software says what each piece of a machine's software can do, as this
	// version of Hordwise knows it. The record has only what was seen: a
	// version, a name found in a file. nil for a server or client.
	Software []machinereport.Ability `json:"software,omitempty"`

	// RedirectScan and QUICScan judge the scans inside a server's report.
	RedirectScan *Judged `json:"redirect_scan,omitempty"`
	QUICScan     *Judged `json:"quic_scan,omitempty"`
}

// New makes the report of a record that has been judged: its report holds the
// verdicts, and a machine's its readiness.
func New(subjects subject.Set, record results.Record) Document {
	document := Document{Record: record}
	// A record of a newer format was read as far as this version knows it, and is
	// written in this version's layout.
	document.Format = results.CurrentFormat
	switch record.Kind {
	case results.KindService:
		document.Judged = judgedServer(subjects, record.Service)
	case results.KindClient:
		document.Judged = judged(subjects.ClientSummary(record.Client), record.Client.Verdicts)
	case results.KindMachine:
		document.Judged = judgedHost(subjects, record.Machine)
	}
	emptylists.Fill(&document)
	return document
}

// Overview makes the report of a whole results file.
func Overview(report *estate.Report) Document {
	document := Document{
		Record: results.Record{Kind: results.KindReadiness, Format: results.CurrentFormat,
			HordwiseVersion: version.String(), SavedAt: report.Made.UTC().Truncate(time.Second)},
		Readiness: report,
	}
	emptylists.Fill(&document)
	return document
}

// judged starts what is said about a report. verdicts is nil if the policy
// has not judged it.
func judged(summary judgement.Summary, verdicts *judgement.Verdicts) *Judged {
	j := &Judged{HordwiseVersion: version.String(), Summary: summary, Verdicts: map[string]*judgement.Report{}}
	if verdicts != nil {
		j.Policy = verdicts.Policy
		if verdicts.Subjects != nil {
			j.Verdicts = verdicts.Subjects
		}
	}
	return j
}

// judgedServer judges a server's report and the scans inside it.
func judgedServer(subjects subject.Set, report *netreport.Service) *Judged {
	if report == nil {
		return nil
	}
	j := judged(subjects.ServerSummary(report), report.Verdicts)
	j.RedirectScan = judgedServer(subjects, report.RedirectScan)
	j.QUICScan = judgedServer(subjects, report.QUICScan)
	return j
}

func judgedHost(subjects subject.Set, report *machinereport.Report) *Judged {
	var verdicts *judgement.Verdicts
	if v := report.Verdicts; v != nil {
		verdicts = &judgement.Verdicts{Policy: v.Policy, Subjects: v.Subjects}
	}
	j := judged(hostanswer.Summarise(subjects, report.Trust, report.PQReadiness), verdicts)
	j.Readiness = report.PQReadiness
	for _, finder := range subjects.Finders {
		j.Software = append(j.Software, abilities(finder, report)...)
	}
	for _, s := range subjects.Hosts {
		j.Software = append(j.Software, abilities(s, report)...)
	}
	return j
}

// abilities gives what a finder's or subject's software can do, if it has any.
func abilities(source any, report *machinereport.Report) []machinereport.Ability {
	if able, ok := source.(subject.Able); ok {
		return able.Abilities(report)
	}
	return nil
}

// Write writes one document, on one line if compact is true.
func Write(w io.Writer, document Document, compact bool) error {
	encoder := json.NewEncoder(w)
	if !compact {
		encoder.SetIndent("", "  ")
	}
	return encoder.Encode(document)
}
