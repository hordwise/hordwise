package regularfile

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenKeepsTheName(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "link")
	if err := os.WriteFile(filepath.Join(folder, "file"), []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file", path); err != nil {
		t.Fatal(err)
	}
	file, err := Open(path)
	if err != nil || file.Name() != path {
		t.Fatalf("%v, %v", file, err)
	}
	file.Close()
	if data, err := Read(path); err != nil || string(data) != "text" {
		t.Errorf("%q, %v", data, err)
	}
	if _, err := openRegular("/dev/null"); err == nil {
		t.Error("a device was opened")
	}
}

// A link in a container's working folder is not followed out of it.
func TestWorkingFolderIsNotLeft(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if err := os.WriteFile("own", []byte("own"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, "link"); err != nil {
		t.Fatal(err)
	}
	folder := fmt.Sprintf("/proc/%d/cwd/", os.Getpid())
	if data, err := Read(folder + "own"); err != nil || string(data) != "own" {
		t.Errorf("%q, %v", data, err)
	}
	if data, err := Read(folder + "link"); err == nil {
		t.Errorf("read %q", data)
	}
}
