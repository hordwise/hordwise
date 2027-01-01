//go:build !linux

package regularfile

import "os"

// openRegular is openSimply: only Linux can look at a file before it is opened.
func openRegular(path string) (*os.File, error) { return openSimply(path) }
