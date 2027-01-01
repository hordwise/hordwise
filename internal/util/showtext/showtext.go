// Package showtext makes characters visible that would change how the text around them
// reads.
package showtext

import (
	"fmt"
	"strings"
	"unicode"
)

// Direction writes the invisible characters that change the direction of
// the text after them as their number: "{U+202E}". Left in, one in a
// certificate's name makes it read as another name on the screen. A name in
// a right-to-left script needs none of them to be shown properly.
//
// The curly brackets are safe in every format: a web page or a Markdown file
// can be cleaned after its text was escaped, when "<U+202E>" would be a tag
// and "[U+202E]" could start a link.
func Direction(text string) string {
	changes := func(r rune) bool { return unicode.Is(unicode.Bidi_Control, r) }
	if !strings.ContainsFunc(text, changes) {
		return text
	}
	var out strings.Builder
	for _, r := range text {
		if changes(r) {
			fmt.Fprintf(&out, "{U+%04X}", r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}
