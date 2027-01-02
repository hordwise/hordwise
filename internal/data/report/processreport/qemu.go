package processreport

import (
	"path"
	"strings"
)

// IsQEMU says whether a program's file is QEMU, which runs virtual machines, whatever the distribution
// calls it: "qemu-system-x86_64", "qemu-kvm" (Red Hat's) or "kvm" (Proxmox's other name for it).
func IsQEMU(program string) bool {
	name := path.Base(program)
	return strings.HasPrefix(name, "qemu-system-") || name == "qemu-kvm" || name == "kvm"
}
