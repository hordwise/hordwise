package tlsreport

import (
	"strings"
	"testing"
)

// Every extension in the list comes back from its text with its own name, number and
// meaning, and each meaning is a sentence.
func TestExtensionsAreReadBack(t *testing.T) {
	for id, want := range extensions {
		got := ReadExtension(ExtensionText(id))
		if got.Name != want.name || got.Meaning != want.meaning || got.ID == "" {
			t.Errorf("extension %d: %+v", id, got)
		}
		if !strings.HasSuffix(want.meaning, ".") {
			t.Errorf("the meaning of %s has no full stop: %q", want.name, want.meaning)
		}
	}
}

func TestUnknownExtensions(t *testing.T) {
	for text, want := range map[string]Extension{
		ExtensionText(30583):  {"unknown", "30583", unknownExtensionMeaning},
		"server_name":         {"server_name", "", unknownExtensionMeaning},
		"server_name (0":      {"server_name (0", "", unknownExtensionMeaning},
		"server_name (zero)":  {"server_name (zero)", "", unknownExtensionMeaning},
		"server_name (65536)": {"server_name (65536)", "", unknownExtensionMeaning},
		"":                    {"", "", unknownExtensionMeaning},
	} {
		if got := ReadExtension(text); got != want {
			t.Errorf("%q: got %+v, want %+v", text, got, want)
		}
	}
}
