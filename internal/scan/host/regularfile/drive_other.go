//go:build !windows

package regularfile

// emptyDrive changes nothing: only Windows has drives that can be empty.
func emptyDrive(_ string, err error) error { return err }
