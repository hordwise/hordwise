package dotnetprog_test

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/dotnetreport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/dotnetprog"
)

// rows are the rows the finder adds, where nothing was judged.
func rows(report *machinereport.Report) subject.TableRows {
	return dotnetprog.Finder{}.Rows(report, &judgement.Report{}, plain{})
}

// plain is a Drawing that writes no verdicts.
type plain struct{ subject.Drawing }

func (plain) PolicyColumn(judgement.Verdict, []string) string { return "" }

// TestStacksAndTable checks a listed program is a readiness part that says
// no, naming its file, and a row of the table only with readiness answers.
func TestStacksAndTable(t *testing.T) {
	report := &machinereport.Report{DotNetPrograms: []dotnetreport.Program{{Path: "/app/old.exe", Target: "4.5", Why: "built for 4.5"}}}
	parts := dotnetprog.Finder{}.Stacks(report)
	if len(parts) != 1 || parts[0].PostQuantum != machinereport.ReadyNo || parts[0].File != "/app/old.exe" || parts[0].What != ".NET Framework program old.exe" {
		t.Fatalf("parts %+v", parts)
	}
	if items := rows(report).Findings; len(items) != 0 {
		t.Errorf("table items without readiness: %v", items)
	}
	report.PQReadiness = &machinereport.PQReadiness{}
	if items := rows(report).Findings; len(items) != 1 {
		t.Errorf("table items %v", items)
	}
}
