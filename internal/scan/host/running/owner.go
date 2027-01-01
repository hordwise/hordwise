package running

import (
	"os"
	"strconv"
	"strings"
)

// Ordinary accounts start at 1000 on Linux and FreeBSD. Above that, systemd takes a range
// for the accounts it makes for services as they start (DynamicUser), and nobody follows it.
// A directory's accounts (LDAP, Active Directory) are higher still.
const (
	firstOrdinary = 1000
	firstDynamic  = 61184
	lastDynamic   = 65534 // nobody
)

// isOrdinary says whether a user number is a person's account (Process.Ordinary).
func isOrdinary(uid int) bool {
	return uid >= firstOrdinary && (uid < firstDynamic || uid > lastDynamic)
}

// startedByOrdinary says whether the process in a /proc folder was started by an ordinary
// user. It goes by the real user, as the effective one is another's for a program such as
// sudo. One whose user cannot be read is counted as ordinary: it has ended, or is not ours to
// trust.
func startedByOrdinary(folder string) bool {
	status, err := os.ReadFile(folder + "/status")
	if err != nil {
		return true
	}
	for line := range strings.Lines(string(status)) {
		if users, is := strings.CutPrefix(line, "Uid:"); is {
			if fields := strings.Fields(users); len(fields) > 0 { // real, effective, saved, file system
				uid, err := strconv.Atoi(fields[0])
				return err != nil || isOrdinary(uid)
			}
		}
	}
	return true
}

// freebsdUsers reads "ps -axo pid=,ruid=": each process's real user.
func freebsdUsers(text string) map[int]int {
	users := map[int]int{}
	for line := range strings.Lines(text) {
		if fields := strings.Fields(line); len(fields) == 2 {
			pid, pidErr := strconv.Atoi(fields[0])
			uid, uidErr := strconv.Atoi(fields[1])
			if pidErr == nil && uidErr == nil {
				users[pid] = uid
			}
		}
	}
	return users
}
