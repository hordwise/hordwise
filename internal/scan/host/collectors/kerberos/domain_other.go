//go:build !windows

package kerberos

// inDomain is only asked on Windows.
func inDomain() bool { return false }
