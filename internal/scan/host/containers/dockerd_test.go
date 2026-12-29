package containers

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestDataRoot(t *testing.T) {
	for command, want := range map[string]string{
		"dockerd":                                   "",
		"dockerd --data-root=/srv/docker":           "/srv/docker",
		"dockerd -H fd:// --data-root /srv/d --tls": "/srv/d",
		"dockerd --data-root=/a --data-root /b":     "/b", // the last one counts
		"dockerd --data-root":                       "",
		"dockerd --data-root=":                      "",
		"dockerd --data-rooted=/a --exec-root=/b":   "",
		"dockerd -- --data-root=/a":                 "",
		"--data-root=/a":                            "", // the program's own name
		"":                                          "",
	} {
		if got := dataRoot(strings.Fields(command)); got != want {
			t.Errorf("%q: got %q, want %q", command, got, want)
		}
	}
}

// Only Docker's own service on this machine is asked, not another program with the same
// option, nor a Docker inside a container.
func TestStartedRoots(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("making a symbolic link needs a right that a Windows account may not have")
	}
	root := t.TempDir()
	inside := t.TempDir()
	process := func(pid, program, seen string, arguments ...string) {
		t.Helper()
		writePlace(t, root, "proc/"+pid+"/cmdline", strings.Join(arguments, "\x00")+"\x00")
		for name, target := range map[string]string{"exe": program, "root": seen} {
			if err := os.Symlink(target, filepath.Join(root, "proc", pid, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	process("10", "/usr/bin/dockerd", root, "/usr/bin/dockerd", "--data-root=/srv/started/")
	process("11", "/usr/bin/dockerd (deleted)", root, "dockerd", "--data-root", "/srv/replaced")
	process("12", "/usr/bin/other", root, "dockerd", "--data-root=/no/other")
	process("13", "/usr/bin/dockerd", inside, "dockerd", "--data-root=/no/inside")
	process("14", "/usr/bin/dockerd", root, "dockerd", "--data-root=relative")
	process("15", "/usr/bin/dockerd", root, "dockerd")
	process("1x", "/usr/bin/dockerd", root, "dockerd", "--data-root=/no/process")

	bases := dockerBases(root)
	for _, want := range []string{"/srv/started", "/srv/replaced"} {
		if !slices.Contains(bases, want) {
			t.Errorf("%s is missing from %q", want, bases)
		}
		// The containerd that Docker starts keeps its files there too.
		if !slices.Contains(containerdBases(root), want+"/containerd/daemon") {
			t.Errorf("containerd's folder in %s is missing", want)
		}
	}
	if len(bases) != 5 { // those two, and the three usual ones
		t.Errorf("got %q", bases)
	}
}
