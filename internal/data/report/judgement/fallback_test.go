package judgement

import "testing"

// A fallback's reason names the other side, and is still known as one. A reason of the
// user's own is left alone.
func TestFallbackFor(t *testing.T) {
	for _, c := range []struct{ others, reason, want string }{
		{Servers, FallbackReason, "fallback for servers that do not support post-quantum"},
		{ClientsOrServers, TLS12FallbackReason, "fallback for clients or servers that do not support TLS 1.3"},
		{Clients, FallbackReason, FallbackReason},
		{Servers, "for our own clients only", "for our own clients only"},
	} {
		before := Verdict{Reasons: []Reason{{Text: c.reason}}}
		got := FallbackFor(c.others, before).Reasons[0].Text
		if got != c.want || before.Reasons[0].Text != c.reason {
			t.Errorf("%s: got %q, want %q (the verdict given now says %q)", c.others, got, c.want, before.Reasons[0].Text)
		}
		if IsFallback(got) != IsFallback(c.reason) {
			t.Errorf("%q: a fallback? %v", got, IsFallback(got))
		}
	}
	dtls := ForDTLS(FallbackFor(Servers, Verdict{Reasons: []Reason{{Text: TLS12FallbackReason}}})).Reasons[0].Text
	if dtls != "fallback for servers that do not support DTLS 1.3" || !IsFallback(dtls) {
		t.Errorf("DTLS: %q", dtls)
	}
}
