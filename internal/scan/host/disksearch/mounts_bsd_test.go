//go:build freebsd || darwin

package disksearch

import (
	"maps"
	"testing"
)

func TestMountReason(t *testing.T) {
	for _, c := range []struct {
		fsType string
		local  bool
		want   string
	}{
		{"ufs", true, ""}, {"zfs", true, ""}, {"apfs", true, ""},
		{"nfs", false, "nfs, a network file system"}, {"smbfs", false, "smbfs, a network file system"},
		{"tmpfs", true, "tmpfs, which is held in memory"}, {"nullfs", true, "nullfs, the same files as another folder"},
		// The type tells more than that its files are elsewhere.
		{"autofs", false, "autofs, which is mounted on demand"},
	} {
		if got := mountReason(c.fsType, c.local); got != c.want {
			t.Errorf("%s: %q, want %q", c.fsType, got, c.want)
		}
	}
}

// This machine's own mounts are read for its real root only.
func TestSkipFoldersFromMounts(t *testing.T) {
	if skips := skipFolders("/samples"); !maps.Equal(skips, alwaysSkipped) {
		t.Errorf("for a folder of samples: %v", skips)
	}
	own := skipFolders("/")
	for folder := range alwaysSkipped {
		if own[folder] == "" {
			t.Errorf("%s is not left out", folder)
		}
	}
	if own["/"] != "" {
		t.Errorf("the system's own disk is left out: %s", own["/"])
	}
	// /dev is mounted on every FreeBSD and macOS.
	if own["/dev"] != "devfs, which holds no files on a disk" {
		t.Errorf("the mounts were not read: %v", own)
	}
}
