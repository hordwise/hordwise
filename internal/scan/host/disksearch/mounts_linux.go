package disksearch

import (
	"os"
	"strings"
)

// defaultStarts is where the walk starts when no folders are given: the
// whole file tree. Other local disks (a separate /opt, /home or /var) are
// mounted inside it and are walked too.
func defaultStarts() []string { return []string{"/"} }

// skippedTypes are the file system types left out, with the reason.
var skippedTypes = map[string]string{
	// Not real files: the kernel's views of itself.
	"proc": "which holds no files on a disk", "sysfs": "which holds no files on a disk", "devtmpfs": "which holds no files on a disk", "devpts": "which holds no files on a disk",
	"cgroup": "which holds no files on a disk", "cgroup2": "which holds no files on a disk", "securityfs": "which holds no files on a disk", "debugfs": "which holds no files on a disk",
	"tracefs": "which holds no files on a disk", "pstore": "which holds no files on a disk", "bpf": "which holds no files on a disk", "mqueue": "which holds no files on a disk",
	"hugetlbfs": "which holds no files on a disk", "configfs": "which holds no files on a disk", "fusectl": "which holds no files on a disk", "binfmt_misc": "which holds no files on a disk",
	"nsfs": "which holds no files on a disk", "efivarfs": "which holds no files on a disk", "selinuxfs": "which holds no files on a disk", "rpc_pipefs": "which holds no files on a disk",
	"autofs": "which is mounted on demand",
	// In memory, emptied at every start.
	"tmpfs": "which is held in memory", "ramfs": "which is held in memory",
	// Another machine's files.
	"nfs": "a network file system", "nfs4": "a network file system", "cifs": "a network file system", "smb3": "a network file system",
	"smbfs": "a network file system", "ncpfs": "a network file system", "9p": "a network or virtual machine share",
	"afs": "a network file system", "ceph": "a network file system", "glusterfs": "a network file system",
	"fuse.glusterfs": "a network file system", "fuse.sshfs": "a network file system", "lustre": "a network file system",
	"gpfs": "a network file system", "fuse.rclone": "a network file system", "fuse.s3fs": "a network file system",
	"beegfs": "a network file system", "fuse.beegfs": "a network file system", "davfs": "a network file system",
	"fuse.davfs2": "a network file system", "fuse.ceph": "a network file system", "fuse.ceph-fuse": "a network file system",
	"fuse.curlftpfs": "a network file system", "fuse.smbnetfs": "a network file system", "fuse.gvfsd-fuse": "a network file system",
	"fuse.gcsfuse": "a network file system", "fuse.goofys": "a network file system", "fuse.blobfuse": "a network file system",
	"fuse.juicefs": "a network file system", "fuse.moosefs": "a network file system", "fuse.seaweedfs": "a network file system",
	"ocfs2": "a shared cluster file system", "gfs2": "a shared cluster file system",
	// The files of the machine that runs this virtual machine.
	"virtiofs": "a virtual machine share", "vboxsf": "a virtual machine share", "vmhgfs": "a virtual machine share",
	"fuse.vmhgfs-fuse": "a virtual machine share", "drvfs": "a virtual machine share",
	// A running container's view of its image (Docker, Podman, containerd,
	// CRI-O). The image's layers are ordinary folders on the disk (under
	// /var/lib/docker, /var/lib/containers or /var/lib/containerd) and are
	// searched there; walking the view as well would report every file
	// twice. fuse-overlayfs is the same for rootless Podman.
	"overlay": "a container's view of image layers searched elsewhere", "fuse.fuse-overlayfs": "a container's view of image layers searched elsewhere",
}

// alwaysSkipped are left out whatever the mount table says.
var alwaysSkipped = map[string]string{"/proc": "holds no files on a disk", "/sys": "holds no files on a disk", "/dev": "holds no files on a disk"}

// skipFolders lists the mount points to leave out, from the kernel's
// mount table (only for this machine, root "/").
func skipFolders(root string) map[string]string {
	skips := map[string]string{}
	for folder, reason := range alwaysSkipped {
		skips[folder] = reason
	}
	if root != "" && root != "/" {
		return skips
	}
	if data, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		skipMounts(skips, string(data))
	}
	return skips
}

// skipMounts adds the folders of a mount table that are to be left out.
func skipMounts(skips map[string]string, table string) {
	for folder, fsType := range parseMountInfo(table) {
		if reason, skip := skippedTypes[fsType]; skip {
			skips[folder] = fsType + ", " + reason
		}
	}
}

// mountEscapes undoes the escapes of the mount table.
var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// parseMountInfo reads /proc/self/mountinfo: one mount per line, the
// fifth field is where it is mounted, and the file system type is the
// first field after " - ". For example:
//
//	36 25 0:32 / /proc rw,nosuid shared:13 - proc proc rw
//
// Spaces, tabs, line breaks and backslashes in folder names are written as
// \040, \011, \012 and \134.
func parseMountInfo(text string) map[string]string {
	mounts := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		before, after, found := strings.Cut(line, " - ")
		fields, tail := strings.Fields(before), strings.Fields(after)
		if !found || len(fields) < 5 || len(tail) < 1 {
			continue
		}
		folder := mountEscapes.Replace(fields[4])
		mounts[folder] = tail[0]
	}
	return mounts
}
