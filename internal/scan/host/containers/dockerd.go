package containers

// Docker's folder when only its command line names it: "dockerd --data-root /srv/docker",
// usually written in a systemd unit. It is known only while Docker runs.
//
// A command line can hold secrets, so nothing but this option's value is kept, and only of
// Docker's own service. The option is one of those agreed one by one; the others are in
// TestStartSettingsAreTheAgreedOnes. They are asked for through collecting.Started, which comes
// after the disk search. This one is needed before it, to say whose the files found are.

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// maxCommand is the most of a command line that is read.
const maxCommand = 64 << 10

// startedHere is dockerdRoots for this machine. It looks once, as the folders are asked for
// again with each container's name, and a busy server has thousands of processes.
var startedHere = sync.OnceValue(func() []string { return dockerdRoots("/") })

// startedRoots gives the folders that the running Docker services were told to use.
func startedRoots(root string) []string {
	if root == "/" {
		return startedHere()
	}
	return dockerdRoots(root)
}

// dockerdRoots is startedRoots for the processes in root's /proc. It finds none on a system
// without one like Linux's.
func dockerdRoots(root string) []string {
	own, err := os.Stat(root)
	if err != nil {
		return nil
	}
	found := []string{}
	programs, _ := filepath.Glob(filepath.Join(root, "proc", "[0-9]*", "exe"))
	for _, program := range programs {
		// The kernel adds " (deleted)" to a program that an update has replaced.
		name, err := os.Readlink(program)
		if err != nil || filepath.Base(strings.TrimSuffix(name, " (deleted)")) != "dockerd" {
			continue
		}
		folder := filepath.Dir(program)
		if _, err := strconv.Atoi(filepath.Base(folder)); err != nil {
			continue
		}
		// Docker inside a container names a folder of the container's, not of this machine's.
		if seen, err := os.Stat(filepath.Join(folder, "root")); err != nil || !os.SameFile(own, seen) {
			continue
		}
		if value := dataRoot(commandOf(filepath.Join(folder, "cmdline"))); value != "" {
			found = append(found, value)
		}
	}
	return found
}

// commandOf gives the arguments in a /proc/<pid>/cmdline, each of which ends with a NUL.
func commandOf(file string) []string {
	handle, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer handle.Close()
	data, err := io.ReadAll(io.LimitReader(handle, maxCommand))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
}

// dataRoot gives the value of "--data-root", as "--data-root=/srv/docker" or in the argument
// after it. The last one counts, as it does for Docker. "" is none.
func dataRoot(arguments []string) string {
	const option = "--data-root"
	folder := ""
	for i := 1; i < len(arguments); i++ { // the first is the program
		if arguments[i] == "--" {
			break // what follows is no option
		}
		if value, is := strings.CutPrefix(arguments[i], option+"="); is {
			folder = value
		} else if arguments[i] == option && i+1 < len(arguments) {
			i++
			folder = arguments[i]
		}
	}
	return folder
}
