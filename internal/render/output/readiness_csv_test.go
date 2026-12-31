package output

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/judge/estate"
)

// TestCSVStartsWithByteOrderMark checks the mark that lets Excel read the
// file as UTF-8.
func TestCSVStartsWithByteOrderMark(t *testing.T) {
	var out strings.Builder
	if err := WriteReadinessCSV(&out, &estate.Report{}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "\uFEFFkind,") {
		t.Errorf("starts %q", out.String()[:12])
	}
}
