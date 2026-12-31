package hostscan

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/judge/readiness"
	"github.com/hordwise/hordwise/internal/scan/host/running"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// A file in a container's folder is never "not seen": programs inside
// containers are not looked into.
func TestContainerFilesAlwaysCount(t *testing.T) {
	parts := []subject.StackPart{}
	for _, path := range []string{
		"/var/lib/incus/storage-pools/p/containers/c/rootfs/usr/lib/libcrypto.so.3",
		"/home/a/.local/share/containers/storage/overlay/x/diff/usr/lib/libcrypto.so.3",
		"/var/lib/docker/overlay2/x/diff/usr/lib/libcrypto.so.3",
		"/opt/unused/libcrypto.so.3",
	} {
		parts = append(parts, subject.StackPart{PQPart: machinereport.PQPart{Protocol: machinereport.AnswerTLS, Path: path}, File: path})
	}
	got := markUse(&machinereport.Report{}, parts, running.Result{})
	for i, part := range got {
		want := ""
		if i == len(got)-1 {
			want = machinereport.UseNotSeen
		}
		if part.Use != want {
			t.Errorf("%s: %q", part.Path, part.Use)
		}
	}
}

// markUse records the use of the parts' files as a scan would, then marks
// the parts from what was recorded, as reading a report does.
func markUse(report *machinereport.Report, parts []subject.StackPart, result running.Result) []machinereport.PQPart {
	files := []watchedFile{}
	for _, part := range parts {
		if part.File != "" {
			files = append(files, watchedFile{part.File, part.Folder})
		}
	}
	recordUse(report, files, result)
	return readiness.ApplyUse(list.All(), report, parts)
}
