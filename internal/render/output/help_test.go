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
	for _, said := range []string{of("PKCS1-v1.5"), of("AES-192"), of("AES-XCBC"), of("AES-CMAC"), standard.Primitives["AES-192"].Reason, standard.Primitives["UMAC-64"].Reason, standard.Primitives["UMAC-128"].Reason,
		of("SHA-224"), of("HMAC-SHA-1"), standard.Primitives["SHA-1"].Reason, standard.Primitives["DSA"].Reason,
		standard.Primitives["HMAC-SHA-1"].Reason, standard.Primitives["AES-128"].Reason, standard.Primitives["CBC"].Reason, standard.Primitives["CTR"].Reason,
		standard.Uses["weak-mac"]["CBC"].Reason, standard.Uses["weak-mac"]["CTR"].Reason,
		standard.Primitives["RSA-key-transport"].Reason, standard.Primitives["ECDH-static"].Reason, judgement.ClassicalCertificateReason,
		judgement.FallbackReason, judgement.TLS12FallbackReason, judgement.DTLS12FallbackReason} {
		if !slices.ContainsFunc(helpEntries, func(e helpEntry) bool { return e.shown == said && e.inText != "" }) {
			t.Errorf("%q has no explanation", said)
		}
	}
}

// TestReasonAlone: a reason beside an algorithm that has its own column is explained too,
// but not twice where the reason names the algorithm, nor inside another's reason.
func TestReasonAlone(t *testing.T) {
	for reason, want := range map[string]int{
		"being phased out":                          1,
		"HMAC-SHA-1: being phased out":              1,
		"weaker against quantum computers":          1,
		"rarely used":                               1,
		"AES-XCBC, AES-CMAC: rarely used":           1,
		"secure but rarely used":                    0,
		"AES-128: weaker against quantum computers": 1,
		"AES-192: rarely used":                      1,
		"UMAC-64: short 64-bit integrity check":     1,
		"DSA: no longer approved":                   1,
		"classical fallback":                        1,
		"ECDHE: TLS 1.2 fallback":                   1,
		"ECDHE: DTLS 1.2 fallback":                  1, // and not TLS 1.2's inside it
	} {
		page := &document{html: true}
		namedTable(page, 2, []string{"NAME", verdictColumn}, [][]string{{"a", "non-compliant (" + reason + ")"}})
		if got := strings.Count(page.String(), `class="help"`); got != want {
			t.Errorf("%q has %d popups, want %d:\n%s", reason, got, want, page.String())
		}
	}
	text := &document{}
	namedTable(text, 2, []string{"NAME", verdictColumn}, [][]string{{"HMAC-SHA-1", "non-compliant (being phased out)"}})
	if !strings.Contains(strings.Join(strings.Fields(text.String()), " "), "The policy prefers a version with SHA-256.") {
		t.Errorf("not explained in text:\n%s", text.String())
	}
}

// TestPhraseAt: a phrase is found whole, at the start, in the middle and more than once,
// but not as the end of a longer word.
func TestPhraseAt(t *testing.T) {
	const phrase = "TLS 1.2 fallback"
	for text, want := range map[string]string{
		phrase:                                   "X",
		"ECDHE: " + phrase + " (" + phrase + ")": "ECDHE: X (X)",
		"D" + phrase:                             "D" + phrase,
		"D" + phrase + ", " + phrase:             "D" + phrase + ", X",
		"":                                       "",
	} {
		if got := replacePhrase(text, phrase, "X"); got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
	if got := replacePhrase("libssl, but unused", ", but", "X"); got != "libsslX unused" {
		t.Errorf("a phrase that starts with a comma: %q", got)
	}
}
