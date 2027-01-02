// Package list is the list of subjects: the one place that names them. The command line
// hands it to the code that judges and draws (see subject.Set). Adding a check is a new
// package under internal/subject and one line here, and for the scan the same in
// scan/host/collectors, with the same name.
package list

import (
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/certfiles"
	"github.com/hordwise/hordwise/internal/subject/citrix"
	"github.com/hordwise/hordwise/internal/subject/cryptopolicy"
	"github.com/hordwise/hordwise/internal/subject/disk"
	"github.com/hordwise/hordwise/internal/subject/dotnet"
	"github.com/hordwise/hordwise/internal/subject/dotnetprog"
	"github.com/hordwise/hordwise/internal/subject/encryptionkeys"
	"github.com/hordwise/hordwise/internal/subject/gnutlssettings"
	"github.com/hordwise/hordwise/internal/subject/goprog"
	"github.com/hordwise/hordwise/internal/subject/ike"
	"github.com/hordwise/hordwise/internal/subject/installed"
	"github.com/hordwise/hordwise/internal/subject/java"
	"github.com/hordwise/hordwise/internal/subject/kerberos"
	"github.com/hordwise/hordwise/internal/subject/libraries"
	"github.com/hordwise/hordwise/internal/subject/machinecerts"
	"github.com/hordwise/hordwise/internal/subject/macostls"
	"github.com/hordwise/hordwise/internal/subject/mssql"
	"github.com/hordwise/hordwise/internal/subject/nodejs"
	"github.com/hordwise/hordwise/internal/subject/openssh"
	"github.com/hordwise/hordwise/internal/subject/opensslsettings"
	"github.com/hordwise/hordwise/internal/subject/oracle"
	"github.com/hordwise/hordwise/internal/subject/pptp"
	"github.com/hordwise/hordwise/internal/subject/radius"
	"github.com/hordwise/hordwise/internal/subject/rdp"
	"github.com/hordwise/hordwise/internal/subject/rustdesk"
	"github.com/hordwise/hordwise/internal/subject/schannel"
	"github.com/hordwise/hordwise/internal/subject/services"
	"github.com/hordwise/hordwise/internal/subject/servicesettings"
	"github.com/hordwise/hordwise/internal/subject/signingkeys"
	"github.com/hordwise/hordwise/internal/subject/smb"
	"github.com/hordwise/hordwise/internal/subject/spice"
	"github.com/hordwise/hordwise/internal/subject/ssh"
	"github.com/hordwise/hordwise/internal/subject/stackanswers"
	"github.com/hordwise/hordwise/internal/subject/tang"
	"github.com/hordwise/hordwise/internal/subject/tls"
	"github.com/hordwise/hordwise/internal/subject/truststore"
	"github.com/hordwise/hordwise/internal/subject/vnc"
	"github.com/hordwise/hordwise/internal/subject/vpn"
	"github.com/hordwise/hordwise/internal/subject/wincrypto"
	"github.com/hordwise/hordwise/internal/subject/winhttp"
)

// VNC, SQL Server and Remote Desktop come before TLS: they have a TLS report as well, and
// the first subject that is present gives the summary lines, so they (which
// cover the TLS report in them) must come first.
var servers = []subject.Server{
	vnc.Subject{},
	mssql.Subject{},
	rdp.Server{},
	tls.Subject{},
	ssh.Subject{},
	ike.Subject{},
	oracle.Subject{},
	pptp.Subject{},
	smb.Server{},
	spice.Subject{},
	rustdesk.Server{},
	citrix.Server{},
}

// clients are the protocols that are subjects in listening mode, in report
// order. A subject has a Server and a Client when it has both sides.
var clients = []subject.Client{
	tls.ClientSubject{},
	ssh.ClientSubject{},
	ike.ClientSubject{},
}

// finders are the kinds of thing the disk search finds, in the order a file
// is offered to them and their items are listed.
var finders = []subject.Finder{
	libraries.Finder{},        // first: the libraries came before everything else the search finds
	java.InstallationFinder{}, // right after the libraries: the readiness parts keep this order
	java.LibraryFinder{},      // before dotnet and Go: the readiness parts keep this order
	dotnetprog.Finder{},       // before goprog: the readiness parts keep this order
	goprog.Finder{},
	openssh.ContainerFinder{},
}

// hosts are the subjects of the machine's report, in the order they are judged
// and their readiness parts listed. Their collectors are listed in the same order (a test
// checks).
var hosts = []subject.Host{
	installed.Subject{},
	signingkeys.Subject{},
	truststore.Subject{},
	disk.Subject{},
	tang.Subject{},
	cryptopolicy.Subject{},
	openssh.Server{},
	openssh.Client{},
	// The TLS and SSH answers, which the stacks' subjects give their parts to.
	stackanswers.NewTLS(),
	stackanswers.NewSSH(),
	vpn.Subject{},
	schannel.Subject{},
	wincrypto.Subject{},
	dotnet.Subject{},
	kerberos.Subject{},
	smb.Subject{},
	rdp.Machine{},
	citrix.Machine{},
	radius.Subject{},
	rustdesk.Machine{},
	winhttp.Subject{},
	macostls.Subject{},
	// The machine's certificates come last: their readiness parts always
	// followed every other subject's.
	machinecerts.Subject{},
	certfiles.Subject{},
	encryptionkeys.Subject{},
	servicesettings.Subject{},
	opensslsettings.Subject{},
	gnutlssettings.Subject{},
	nodejs.Subject{},
	services.Subject{},
}

// All are all the subjects there are.
func All() subject.Set {
	return subject.Set{Servers: servers, Clients: clients, Finders: finders, Hosts: hosts}
}
