package regularfile

import (
	"errors"
	"io/fs"

	"golang.org/x/sys/windows"
)

// emptyDrive gives the usual error for a file that does not exist if its drive has no disc or card in
// it. A program can name such a file without anybody having chosen it: an OpenSSL has the folder that
// it was built in as the place of its settings, which can be on "D:", and that is often a CD drive.
func emptyDrive(path string, err error) error {
	if errors.Is(err, windows.ERROR_NOT_READY) {
		return &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
	return err
}
