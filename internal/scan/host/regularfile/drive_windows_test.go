package regularfile

import (
	"io/fs"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// TestEmptyDrive: a drive without a disc is as if the file were not there, and nothing else is.
func TestEmptyDrive(t *testing.T) {
	const path = `D:\a\openssl.cnf`
	if err := emptyDrive(path, &fs.PathError{Op: "CreateFile", Path: path, Err: windows.ERROR_NOT_READY}); !os.IsNotExist(err) {
		t.Errorf("no disc: %v", err)
	}
	if err := emptyDrive(path, &fs.PathError{Op: "CreateFile", Path: path, Err: windows.ERROR_ACCESS_DENIED}); os.IsNotExist(err) || err == nil {
		t.Errorf("not allowed: %v", err)
	}
	if err := emptyDrive(path, nil); err != nil {
		t.Errorf("no error: %v", err)
	}
}
