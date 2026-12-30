package judgement

import "testing"

// What is said of TLS 1.2 names DTLS 1.2 instead in a DTLS report, and is still known as a
// fallback. Every other reason is left alone, and so is the verdict given.
func TestForDTLS(t *testing.T) {
	for reason, want := range map[string]string{
		TLS12FallbackReason:       DTLS12FallbackReason,
		FallbackReason:            FallbackReason,
		"our own TLS 1.2 clients": "our own TLS 1.2 clients",
	} {
		before := Verdict{Reasons: []Reason{{Text: reason}}}
		got := ForDTLS(before).Reasons[0].Text
		if got != want || before.Reasons[0].Text != reason {
			t.Errorf("%q: got %q, want %q (the verdict given now says %q)", reason, got, want, before.Reasons[0].Text)
		}
		if IsFallback(got) != IsFallback(reason) {
			t.Errorf("%q: a fallback? %v", got, IsFallback(got))
		}
	}
}
