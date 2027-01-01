package regularfile

import (
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// openRegular opens a file only once it is known to be an ordinary one. Opening a device can
// do something by itself (rewind a tape, start a watchdog), and a name that was looked at may
// lead to one a moment later. With O_PATH, Linux finds the file without opening it. It is then
// opened by that handle, and not by its name.
func openRegular(path string) (*os.File, error) {
	handle, err := os.OpenFile(path, unix.O_PATH, 0)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	info, err := handle.Stat()
	if err != nil {
		return nil, err
	}
	if err := mustBeRegular(path, info); err != nil {
		return nil, err
	}
	fd, err := syscall.Open("/proc/self/fd/"+strconv.Itoa(int(handle.Fd())), syscall.O_RDONLY|syscall.O_CLOEXEC|nonBlocking, 0)
	if err == syscall.ENOENT { // no /proc here, as in some containers
		return openSimply(path)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}
