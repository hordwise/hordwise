package output

import (
	"slices"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/judge/policy"
	"github.com/dernspur/dernspur/internal/subject/list"
)

// TestExplainedBelowTheTable: text and Markdown have no "?" buttons, so a short reason is
// explained by a sentence under the first table of a section that has it, and only there.
func TestExplainedBelowTheTable(t *testing.T) {
	const classical, padding = "means that a future quantum computer could break the key", "is an older way of preparing data"
	names := []string{"NAME", verdictColumn}
	one := [][]string{{"a", "compliant (classical, accepted for now)"}}
	both := [][]string{{"b", "compliant (classical, accepted for now; PKCS1-v1.5: older padding)"}}
	for name, text := range map[string]*document{"text": {}, "Markdown": {markdown: true}, "web page": {html: true}} {
		heading(text, "CERTIFICATES")
		namedTable(text, 2, names, one)
		first := text.String()
		namedTable(text, 2, names, both)
		namedTable(text, 2, names, [][]string{{"c", "compliant"}})
		section := text.String()
		heading(text, "HOST KEYS")
		table(text, 2, one)
		all := text.String()

		want := 1
		if text.html {
			want = 0 // the explanation is in the popups
		}
		for _, c := range []struct {
			where, page, sentence string
			want                  int
		}{
			{"first table", first, classical, want}, {"first table", first, padding, 0},
			{"section", section, classical, want}, {"section", section, padding, want},
			{"both sections", all, classical, 2 * want},
		} {
			if text.html && c.sentence == padding {
				continue // the popup has the same words
			}
			if got := strings.Count(strings.Join(strings.Fields(c.page), " "), c.sentence); got != c.want {
				t.Errorf("%s, %s: %q is there %d times, want %d:\n%s", name, c.where, c.sentence, got, c.want, c.page)
			}
		}
	}
}

// TestShortReasonsAreThePolicys: the "?" is found by the policy's own words, so a reason
// that is reworded there and not here would lose its explanation.
func TestShortReasonsAreThePolicys(t *testing.T) {
	standard := policy.BuiltIn(policy.Standard, list.All())
	of := func(primitive string) string { return primitive + ": " + standard.Primitives[primitive].Reason }
	for _, said := range []string{of("PKCS1-v1.5"), of("AES-128"), standard.Primitives["CBC"].Reason, standard.Primitives["CTR"].Reason,
		standard.Uses["weak-mac"]["CBC"].Reason, standard.Uses["weak-mac"]["CTR"].Reason,
		standard.Primitives["RSA-key-transport"].Reason, standard.Primitives["ECDH-static"].Reason, judgement.ClassicalCertificateReason} {
		if !slices.ContainsFunc(helpEntries, func(e helpEntry) bool { return e.shown == said && e.inText != "" }) {
			t.Errorf("%q has no explanation", said)
		}
	}
}
