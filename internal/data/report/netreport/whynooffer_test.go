package netreport

import "testing"

// TestWhyNoOffer: each way that a client can go unread has a short reason.
func TestWhyNoOffer(t *testing.T) {
	for problem, want := range map[string]string{
		"": "",
		"the client left without sending anything":                                            "the client sent nothing",
		WebRequestWithoutTLS:                                                                  "the client did not ask for TLS",
		"the SMTP client said goodbye without asking for TLS":                                 "the client did not ask for TLS",
		"the client sent something that Hordwise does not recognise, starting with \"HELLO\"": "the client sent something that Hordwise does not recognise",
		"made-up failure": "the client's offer could not be read",
	} {
		client := &Client{}
		if problem != "" {
			client.Problems = []string{problem}
		}
		if got := client.WhyNoOffer(); got != want {
			t.Errorf("%q: %q, want %q", problem, got, want)
		}
	}
}
