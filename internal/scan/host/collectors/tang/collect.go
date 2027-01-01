// Package tang reads the keys of the machine's Tang server, which lets other machines unlock
// their encrypted disks over the network (this file finds the server, keys.go reads its keys).
// They are judged from the report, by subject/tang.
//
// The server is never connected to. One in a container is not looked for.
package tang

import (
	"errors"
	"io/fs"
	"path"
	"slices"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/opensshreport"
	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/data/report/tangreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/problem"
	"github.com/hordwise/hordwise/internal/scan/host/rootfs"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// Collector reads the Tang server's keys. It holds nothing.
type Collector struct{}

var (
	_ collecting.Collecting   = Collector{}
	_ collecting.AfterRunning = Collector{}
)

const (
	// usualFolder is where Tang keeps its keys, unless its service says otherwise.
	usualFolder = "/var/db/tang"
	// freeBSDProgram is the program of FreeBSD's port.
	freeBSDProgram = "/usr/local/libexec/tangd"
	// service is what FreeBSD's rc.conf calls it, and the name of the program's file.
	service = "tangd"
)

// found is what the collector leaves for itself until the running programs are known.
type found struct {
	starts string // opensshreport.StartsYes, StartsNo or "" if not known
	ports  []int  // those that systemd listens on for it
	local  bool   // only this machine can reach them
}

var foundSlot = collecting.NewSlot[found]("tang server")

// Collect finds the server and reads its keys.
func (Collector) Collect(report *machinereport.Report, root string, work *collecting.Workspace) {
	server, how := &tangreport.Server{Folder: usualFolder, Ports: []int{}, Keys: []tangreport.Key{}}, found{}
	switch report.Machine.OS {
	case "linux":
		server.Program, server.Folder = linuxServer(root)
		if server.Program != "" {
			how.starts = sysconfig.SystemdStarts(root, server.Program)
			how.ports, how.local = sysconfig.SocketPorts(root, "tangd.socket")
		}
	case "freebsd":
		if _, err := rootfs.Stat(root, freeBSDProgram); err == nil {
			server.Program = freeBSDProgram
			if values, err := sysconfig.RCValues(root, service); err == nil {
				how.starts = opensshreport.StartsNo
				if sysconfig.RCEnabled(values, service) {
					how.starts = opensshreport.StartsYes
				}
				if folder := values["tangd_jwkdir"]; path.IsAbs(folder) {
					server.Folder = path.Clean(folder)
				}
			}
		}
	default:
		return
	}

	keys, err := readKeys(root, server.Folder)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, fs.ErrPermission):
		server.NotRead = "only root may read them"
		report.Problems = append(report.Problems, "Hordwise could not read the keys of the Tang server in "+server.Folder+
			", as only root may read them. To include them, run Hordwise as root.")
	case err != nil:
		server.NotRead = err.Error()
		report.Problems = append(report.Problems, problem.CouldNot("read the keys of the Tang server", err))
	default:
		server.Keys = append(server.Keys, keys...)
	}
	if server.Program == "" && len(server.Keys) == 0 && server.NotRead == "" {
		return
	}
	report.TangServer = server
	foundSlot.Keep(work, how)
}

// linuxServer gives the program and the folder of keys that the systemd service names:
// "/usr/libexec/tangd /var/db/tang", with options before the folder for one that listens itself.
func linuxServer(root string) (program, folder string) {
	for _, unit := range []string{"tangd@.service", "tangd.service"} {
		command := sysconfig.ServiceCommand(root, unit)
		if len(command) == 0 || path.Base(command[0]) != service {
			continue
		}
		if last := command[len(command)-1]; len(command) > 1 && path.IsAbs(last) {
			return command[0], path.Clean(last)
		}
		return command[0], usualFolder // the folder is in a variable
	}
	return "", usualFolder
}

// MarkUse says whether the server was running. Usually systemd listens for it, and starts the
// program for each connection.
func (Collector) MarkUse(report *machinereport.Report, work *collecting.Workspace, processes *processreport.Result) {
	server := report.TangServer
	how, kept := foundSlot.Kept(work)
	if server == nil || server.Program == "" || !kept || processes == nil {
		return
	}
	for _, process := range processes.Processes {
		switch {
		case process.FileName() == service:
			if server.Use == "" {
				server.Use = machinereport.UseRunning
			}
			addPorts(server, process.Ports)
		case process.FileName() == "systemd":
			addPorts(server, slices.DeleteFunc(slices.Clone(process.Ports), func(port int) bool { return !slices.Contains(how.ports, port) }))
		}
	}
	if len(server.Ports) > 0 {
		server.Use = machinereport.UseListening
	}
	if server.Use != "" || how.local {
		return // the scan does not see a port that only this machine can reach
	}
	for _, process := range processes.Unread { // somebody listens there, and only root may know who
		if slices.ContainsFunc(process.Ports, func(port int) bool { return slices.Contains(how.ports, port) }) {
			return
		}
	}
	switch how.starts {
	case opensshreport.StartsYes:
		server.Use = machinereport.UseSetToStart
	case opensshreport.StartsNo:
		server.Use = machinereport.UseSwitchedOff
	default:
		server.Use = machinereport.UseNotSeen
	}
}

// addPorts adds ports that are not listed yet.
func addPorts(server *tangreport.Server, ports []int) {
	for _, port := range ports {
		if !slices.Contains(server.Ports, port) {
			server.Ports = append(server.Ports, port)
		}
	}
	slices.Sort(server.Ports)
}
