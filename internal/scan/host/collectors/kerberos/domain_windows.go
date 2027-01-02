package kerberos

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// inDomain says whether this machine has joined an Active Directory domain. Every user may ask. If
// that fails, the answer is no: the report then leaves out what Windows allows by default.
func inDomain() bool {
	var name *uint16
	var status uint32
	if err := windows.NetGetJoinInformation(nil, &name, &status); err != nil {
		return false
	}
	_ = windows.NetApiBufferFree((*byte)(unsafe.Pointer(name)))
	return status == syscall.NetSetupDomainName
}
