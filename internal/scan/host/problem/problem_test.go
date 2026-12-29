package problem

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/scalar"
)

// The path is not repeated, unless the error has more to say.
func TestCouldNot(t *testing.T) {
	open := &fs.PathError{Op: "open", Path: "/etc/x", Err: errors.New("is a directory.")}
	for err, want := range map[error]string{
		open:                              "Dernspur could not read /etc/x: is a directory",
		fmt.Errorf("line 3: %w", open):    "Dernspur could not read /etc/x: line 3: open /etc/x: is a directory",
		errors.New("the file is damaged"): "Dernspur could not read /etc/x: the file is damaged",
	} {
		if got := CouldNot("read /etc/x", err); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// One problem for each reason, each file named once, and advice only where it helps.
func TestAddFiles(t *testing.T) {
	refused := func(path string) machinereport.FileNotRead {
		return File(path, &fs.PathError{Op: "open", Path: path, Err: fs.ErrPermission})
	}
	damaged := errors.New("damaged")
	for _, test := range []struct {
		root  scalar.Tri
		files []machinereport.FileNotRead
		want  []string
	}{
		{scalar.No, nil, nil},
		{scalar.No, []machinereport.FileNotRead{refused("/a"), File("/d", damaged), refused("/b"), refused("/a"), refused("/c")},
			[]string{"Dernspur did not have permission to read 3 files: /a, /b and /c. To include them, run Dernspur as " + Administrator() + ".",
				"Dernspur could not read /d: damaged"}},
		{scalar.No, []machinereport.FileNotRead{refused("/a")}, []string{"Dernspur did not have permission to read /a. To include it, run Dernspur as " + Administrator() + "."}},
		{scalar.Yes, []machinereport.FileNotRead{refused("/a"), File("/d", damaged), File("/e", damaged)},
			[]string{"Dernspur did not have permission to read /a", "Dernspur could not read 2 files (damaged): /d and /e"}},
	} {
		report := &machinereport.Report{Machine: machinereport.Machine{Administrator: test.root}, FilesNotRead: test.files}
		AddFiles(report)
		if !slices.Equal(report.Problems, test.want) {
			t.Errorf("got %q, want %q", report.Problems, test.want)
		}
	}
}
