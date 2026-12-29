package certfiles

import (
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
)

// TestOneFileDoesNotHideTheOthers checks that a file that stops the reader
// is listed, and the files after it are still read.
func TestOneFileDoesNotHideTheOthers(t *testing.T) {
	log.SetOutput(io.Discard) // the trace of the panic made here
	defer log.SetOutput(os.Stderr)

	report := &machinereport.Report{}
	read := []string{}
	readEach(report, []string{"/a", "/bad", "/c"}, func(path string) {
		if path == "/bad" {
			panic("broken")
		}
		read = append(read, path)
	})
	if !slices.Equal(read, []string{"/a", "/c"}) {
		t.Errorf("read %q", read)
	}
	if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "/bad") {
		t.Errorf("problems %q", report.Problems)
	}
}
