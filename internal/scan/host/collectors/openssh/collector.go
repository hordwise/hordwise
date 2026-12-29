// Package openssh reads the settings of the machine's own OpenSSH into the report, for
// the subjects of package subject/openssh: the server's (server.go), with its host keys
// and certificates and the keys that can log in (authorizedkeys.go), and the client's
// (client.go). shared.go holds what both use. The OpenSSH of images and containers is
// in containers.go.
package openssh

import (
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/scan/host/collecting"
	"github.com/dernspur/dernspur/internal/scan/host/namedfiles"
	"github.com/dernspur/dernspur/internal/scan/host/serviceconf"
)

// Server reads the OpenSSH servers, and Client the clients. They hold nothing.
type (
	Server struct{}
	Client struct{}
)

var (
	_ collecting.Collecting = Server{}
	_ collecting.Collecting = Client{}
	_ collecting.Pathed     = Server{}
	_ collecting.Watched    = Server{}
	_ collecting.Pathed     = Client{}
)

// Collect finds each sshd and reads its settings, host keys, certificates
// and the keys that can log in.
func (Server) Collect(report *machinereport.Report, root string, work *collecting.Workspace) {
	collectServers(report, root, namedfiles.Here(work, root)[serviceconf.OpenSSH])
}

// Collect finds each ssh program and reads its settings.
func (Client) Collect(report *machinereport.Report, root string, _ *collecting.Workspace) {
	collectClients(report, root)
}

// Paths are the files and folders the findings are at (see
// collecting.Pathed).
func (Client) Paths(report *machinereport.Report) []string {
	paths := []string{}
	for _, c := range report.SSHClients {
		paths = append(paths, c.Path)
	}
	return paths
}

// Paths are the files and folders the findings are at (see
// collecting.Pathed).
func (Server) Paths(report *machinereport.Report) []string {
	paths := []string{}
	for _, s := range report.SSHServers {
		paths = append(paths, s.Path)
	}
	return paths
}

// WatchedFiles are the servers' programs (see collecting.Watched).
func (Server) WatchedFiles(report *machinereport.Report) []string {
	files := []string{}
	for _, server := range report.SSHServers {
		files = append(files, server.Program)
	}
	return files
}
