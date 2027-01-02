package sysconfig

// What the system's own settings say of a service: the command it is started with, the ports
// that systemd listens on for it, and FreeBSD's rc.conf.

import (
	"errors"
	"io/fs"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/scan/host/rootfs"
)

// ServiceCommand gives the command of a systemd service ("tangd@.service"), none if there is no
// such service or its command is not known. A word with a variable in it is left out (see
// UnitCommand).
func ServiceCommand(root, unit string) []string {
	command, _ := unitCommand(root, unit, "")
	return command
}

// ServiceFolder gives the folder that a systemd service starts in: "/" if it names none, and "" if there
// is no such service or its command is not known.
func ServiceFolder(root, unit string) string {
	_, folder := unitCommand(root, unit, "")
	return folder
}

// SystemdStarts says whether systemd starts a program, or listens for it, when the machine
// starts: opensshreport.StartsYes, StartsNo or "" if not known.
func SystemdStarts(root, program string) string { return systemdStarts(root, program) }

// SocketPorts gives the TCP ports that systemd listens on for a socket unit ("tangd.socket").
// local is true if other machines cannot reach any of them.
func SocketPorts(root, unit string) (ports []int, local bool) {
	text, err := unitText(root, unit)
	if err != nil {
		return nil, false
	}
	type place struct {
		port     int
		loopback bool
	}
	places := []place{}
	for line := range strings.Lines(text) {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found || strings.TrimSpace(key) != "ListenStream" {
			continue
		}
		value = strings.TrimSpace(value)
		if value == "" { // an empty one clears those before it
			places = nil
			continue
		}
		host, number := "", value
		if strings.Contains(value, ":") {
			if host, number, err = net.SplitHostPort(value); err != nil {
				continue
			}
		}
		// What is not a number is the path of a Unix socket, which is not on the network.
		if port, err := strconv.Atoi(number); err == nil && port > 0 && port < 1<<16 {
			ip := net.ParseIP(host)
			places = append(places, place{port, ip != nil && ip.IsLoopback()})
		}
	}
	local = len(places) > 0
	for _, p := range places {
		ports = append(ports, p.port)
		local = local && p.loopback
	}
	return ports, local
}

// RCValues reads what FreeBSD's rc.conf and the files that go with it set for a service: the
// variables that start with its name ("tangd_enable"), and the others named, with their values. A
// later file wins.
func RCValues(root, service string, others ...string) (map[string]string, error) {
	values := map[string]string{}
	for _, file := range []string{"/etc/defaults/rc.conf", "/etc/rc.conf", "/etc/rc.conf.local", "/etc/rc.conf.d/" + service, "/usr/local/etc/rc.conf.d/" + service} {
		data, err := rootfs.ReadFile(root, file, maxStartFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			name, value, found := strings.Cut(strings.TrimSpace(line), "=")
			if !found || !strings.HasPrefix(name, service+"_") && !slices.Contains(others, name) {
				continue
			}
			value, _, _ = strings.Cut(value, "#")
			values[name] = strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	return values, nil
}

// RCEnabled says whether the values switch a service on, as rc.subr's checkyesno has it.
func RCEnabled(values map[string]string, service string) bool {
	switch strings.ToLower(values[service+"_enable"]) {
	case "yes", "true", "on", "1":
		return true
	}
	return false
}
