// Package openssh reads the settings of the machine's own OpenSSH into the report, for
// the subjects of package subject/openssh: the server's (server.go), with its host keys
// and certificates and the keys that can log in (authorizedkeys.go), and the client's
// (client.go). shared.go holds what both use. The OpenSSH of images and containers is
// in containers.go.
package openssh

import (
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/scan/host/namedfiles"
	"github.com/dernspur/dernspur/internal/scan/host/serviceconf"
	"github.com/dernspur/dernspur/internal/subject"
)

// Server reads the OpenSSH servers, and Client the clients. They hold nothing.
type (
	Server struct{}
	Client struct{}
)

var (
	_ subject.Collecting = Server{}
	_ subject.Collecting = Client{}
)

// Collect finds each sshd and reads its settings, host keys, certificates
// and the keys that can log in.
func (Server) Collect(report *machinereport.Report, root string, work *subject.Workspace) {
	collectServers(report, root, namedfiles.Here(work, root)[serviceconf.OpenSSH])
}

// Collect finds each ssh program and reads its settings.
func (Client) Collect(report *machinereport.Report, root string, _ *subject.Workspace) {
	collectClients(report, root)
}
