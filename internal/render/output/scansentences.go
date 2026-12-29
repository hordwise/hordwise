package output

// This file turns the scan's own notes and problems into the sentences a readable
// report shows. The scan writes most of them as phrases, because a phrase is also
// used inside another sentence ("Unknown (the connection failed ...)"), and results
// files keep them as they were written.

import (
	"strings"
	"unicode/utf8"
)

// scanSentences gives the scan's notes or problems as full sentences.
func scanSentences(items []string) []string {
	sentences := make([]string, 0, len(items))
	for _, item := range items {
		sentences = append(sentences, fullSentence(item))
	}
	return sentences
}

// fullSentence gives a phrase a capital letter and a full stop, if it lacks them.
// A first word with a bracket after it is a program and its file, which keeps the
// letter it has: "payroll (/etc/payroll.conf) names the certificate file ...".
func fullSentence(text string) string {
	if _, rest, _ := strings.Cut(text, " "); !strings.HasPrefix(rest, "(") {
		text = capitalReason(text)
	}
	// The full stop may be inside a closing bracket or quotation mark.
	last, _ := utf8.DecodeLastRuneInString(strings.TrimRight(text, "`)\"'"))
	if text != "" && !strings.ContainsRune(".!?", last) {
		text += "."
	}
	return text
}
