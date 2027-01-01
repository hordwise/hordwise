//go:build unix

package main

import (
	"os/exec"
	"testing"
)

// The shell itself must read a quoted word as that word. Each of these would start "echo".
func TestShellReadsQuotedWords(t *testing.T) {
	for _, word := range []string{"a b", "it's $(echo PWNED)", "'`echo PWNED`'", `x"; echo PWNED; "`, `\'; echo PWNED; '`, "a\nb", "", "*", "'"} {
		said, err := exec.Command("/bin/sh", "-c", "printf %s "+quoted(word)).Output()
		if err != nil || string(said) != word {
			t.Errorf("%q was read as %q (%v)", word, said, err)
		}
	}
}
