// Package rustdesk finds what a machine has of RustDesk, which shows and controls its screen over the
// network: the program's settings and key, and the key of a RustDesk server (this file finds them, and
// files.go reads them). They are judged from the report, by subject/rustdesk.
//
// Nothing is connected to. A RustDesk in a container is not looked for, and nor is a server whose folder
// only its command says.
package rustdesk

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/problem"
	"github.com/hordwise/hordwise/internal/scan/host/rootfs"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
)

// Collector reads the settings and the keys. It holds nothing.
type Collector struct{}

var (
	_ collecting.Collecting   = Collector{}
	_ collecting.AfterRunning = Collector{}
)

// The files in a folder of the program's settings, and the one of a server's key.
const (
	keyFile       = "RustDesk.toml"  // the key pair, beside the computer's ID and its password
	optionsFile   = "RustDesk2.toml" // the options
	serverKeyFile = "id_ed25519"
)

// settingsFolders are patterns for where the program keeps its settings: those of its service, which
// runs as root or Windows' LocalService, and then each user's.
func settingsFolders(system string) []string {
	switch system {
	case "windows":
		drive := os.Getenv("SystemDrive")
		return []string{drive + "/Windows/ServiceProfiles/LocalService/AppData/Roaming/RustDesk/config", drive + "/Users/*/AppData/Roaming/RustDesk/config"}
	case "darwin":
		return []string{"/var/root/Library/Preferences/com.carriez.RustDesk", "/Users/*/Library/Preferences/com.carriez.RustDesk"}
	}
	const flatpak = "/.var/app/com.rustdesk.RustDesk/config/rustdesk"
	return []string{"/root/.config/rustdesk", "/home/*/.config/rustdesk", "/home/*" + flatpak}
}

// serverFolders are where a server keeps its key, which is the folder it is started in: what its service
// says, and then the usual ones of the packages and of a common installation script.
func serverFolders(root, system string) []string {
	folders := []string{}
	add := func(folder string) {
		if folder != "" && folder != "/" && !slices.Contains(folders, folder) {
			folders = append(folders, folder)
		}
	}
	switch system {
	case "linux":
		for _, unit := range []string{"rustdesk-hbbs.service", "hbbs.service", "rustdesksignal.service"} {
			add(sysconfig.ServiceFolder(root, unit))
		}
		add("/var/lib/rustdesk-server")
		add("/opt/rustdesk")
	case "freebsd":
		add("/var/db/rustdesk-server")
	}
	return folders
}

// Collect reads what there is.
func (Collector) Collect(report *machinereport.Report, root string, _ *collecting.Workspace) {
	found := empty()
	for _, pattern := range settingsFolders(report.Machine.OS) {
		for _, folder := range rootfs.Glob(root, pattern) {
			settings, settingsErr := readSettings(root, path.Join(folder, optionsFile))
			hasKey, keyErr := readProgramKey(root, path.Join(folder, keyFile))
			if errors.Is(settingsErr, fs.ErrNotExist) && errors.Is(keyErr, fs.ErrNotExist) {
				continue // a folder that is left over
			}
			settings.File = shown(report, path.Join(folder, optionsFile))
			if settingsErr != nil && !errors.Is(settingsErr, fs.ErrNotExist) { // with no file, every option has its usual value
				settings.NotRead = notRead(report, settings.File, settingsErr)
			}
			found.Computers = append(found.Computers, settings)
			addKey(report, found, path.Join(folder, keyFile), rustdeskreport.KindComputer, hasKey, keyErr)
		}
	}
	for _, folder := range serverFolders(root, report.Machine.OS) {
		file := path.Join(folder, serverKeyFile)
		isKey, err := readServerKey(root, file)
		addKey(report, found, file, rustdeskreport.KindServer, isKey, err)
	}
	if len(found.Computers) > 0 {
		found.Session = rustdeskreport.SessionAlgorithms()
	}
	if len(found.Computers) > 0 || len(found.Keys) > 0 {
		report.RustDesk = found
	}
}

func empty() *rustdeskreport.Machine {
	return &rustdeskreport.Machine{Computers: []rustdeskreport.Settings{}, Session: []settingreport.Algorithm{}, Keys: []rustdeskreport.Key{}}
}

// shown is a path as the machine's own system writes it.
func shown(report *machinereport.Report, file string) string {
	if report.Machine.OS == "windows" {
		return strings.ReplaceAll(file, "/", `\`)
	}
	return file
}

// addKey lists a key that is there, or that could not be read.
func addKey(report *machinereport.Report, found *rustdeskreport.Machine, file, owner string, isKey bool, err error) {
	key := rustdeskreport.Key{File: shown(report, file), Owner: owner}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return
	case err != nil:
		key.NotRead = notRead(report, key.File, err)
	case isKey:
		key.Algorithm = rustdeskreport.KeyAlgorithm
	default: // the program makes its key when it first needs one
		return
	}
	found.Keys = append(found.Keys, key)
}

// notRead reports a file that could not be read, and gives the reason for the table.
func notRead(report *machinereport.Report, file string, err error) string {
	report.FilesNotRead = append(report.FilesNotRead, problem.File(file, err))
	if errors.Is(err, fs.ErrPermission) {
		return "only " + machinereport.AdministratorOf(report.Machine.OS) + " may read it"
	}
	return "could not be read"
}

// MarkUse says whether each was running. One that runs without anything of it having been found is
// reported too, as its settings may be where the scan could not look.
func (Collector) MarkUse(report *machinereport.Report, _ *collecting.Workspace, processes *processreport.Result) {
	if processes == nil {
		return
	}
	program, server := false, false
	for _, process := range slices.Concat(processes.Processes, processes.Unread) {
		switch strings.TrimSuffix(strings.ToLower(process.FileName()), ".exe") {
		case "rustdesk":
			program = true
		case "hbbs":
			server = true
		}
	}
	found := report.RustDesk
	if found == nil {
		if !program && !server {
			return
		}
		found = empty()
		report.RustDesk = found
	}
	if program || len(found.Computers) > 0 {
		found.ProgramUse, found.Session = use(program), rustdeskreport.SessionAlgorithms()
	}
	if server || slices.ContainsFunc(found.Keys, func(key rustdeskreport.Key) bool { return key.Owner == rustdeskreport.KindServer }) {
		found.ServerUse = use(server)
	}
}

func use(running bool) string {
	if running {
		return machinereport.UseRunning
	}
	return machinereport.UseNotSeen
}
