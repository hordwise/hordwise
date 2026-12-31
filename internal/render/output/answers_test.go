package output

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/judge/estate"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// TestAddedAnswerIsShownEverywhere: an answer that no code here names is
// shown in every format of the readiness report.
func TestAddedAnswerIsShownEverywhere(t *testing.T) {
	report := &estate.Report{
		Answers: []subject.MachineAnswer{{Protocol: "Tinc", Label: "Mesh network"}},
		Machines: []estate.Item{{Name: "box", Answer: estate.No,
			Answers: machinereport.NewAnswers(machinereport.AnswerTLS, estate.No, machinereport.AnswerSSH, estate.No, "Tinc", estate.Partly)}},
	}
	for name, test := range map[string]struct {
		write func(*strings.Builder) error
		want  string
	}{
		"text":     {func(w *strings.Builder) error { return WriteReadinessText(list.All(), w, report) }, "Mesh network:       partly ready"},
		"markdown": {func(w *strings.Builder) error { return WriteReadinessMarkdown(list.All(), w, report) }, "Mesh network"},
		"html":     {func(w *strings.Builder) error { return WriteReadinessHTML(w, report) }, `mesh network: <span class="partly">partly ready</span>`},
		"csv":      {func(w *strings.Builder) error { return WriteReadinessCSV(w, report) }, ",mesh_network"},
	} {
		var out strings.Builder
		if err := test.write(&out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), test.want) {
			t.Errorf("%s lacks %q:\n%s", name, test.want, out.String())
		}
	}
}
