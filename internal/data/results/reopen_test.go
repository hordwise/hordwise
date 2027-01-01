package results

import (
	"os"
	"path/filepath"
	"testing"
)

// The name of the results file may lead to another file by the time it is read.
func TestReopen(t *testing.T) {
	folder := t.TempDir()
	path, other := filepath.Join(folder, "results"), filepath.Join(folder, "other")
	for _, name := range []string{path, other} {
		if err := os.WriteFile(name, []byte("text\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader := reopen(file, path)
	if reader == nil {
		t.Fatal("the same file is refused")
	}
	reader.Close()
	if reader := reopen(file, other); reader != nil {
		reader.Close()
		t.Error("another file was read")
	}
}
