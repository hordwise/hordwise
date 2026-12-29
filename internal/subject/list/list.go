// Package list is the list of subjects: the one place that names them. The command line
// hands it to the code that judges and draws (see subject.Set). Adding a check is a new
// package under internal/subject and one line here, and for the scan the same in
// scan/host/collectors, with the same name.
package list

import (
	"github.com/dernspur/dernspur/internal/subject"
	"github.com/dernspur/dernspur/internal/subject/certfiles"
	"github.com/dernspur/dernspur/internal/subject/cryptopolicy"
	"github.com/dernspur/dernspur/internal/subject/disk"
	"github.com/dernspur/dernspur/internal/subject/dotnet"
	"github.com/dernspur/dernspur/internal/subject/dotnetprog"
	"github.com/dernspur/dernspur/internal/subject/gnutlssettings"
	"github.com/dernspur/dernspur/internal/subject/goprog"
	"github.com/dernspur/dernspur/internal/subject/ike"
	"github.com/dernspur/dernspur/internal/subject/installed"
	"github.com/dernspur/dernspur/internal/subject/java"
	"github.com/dernspur/dernspur/internal/subject/kerberos"
	"github.com/dernspur/dernspur/internal/subject/libraries"
	"github.com/dernspur/dernspur/internal/subject/machinecerts"
	"github.com/dernspur/dernspur/internal/subject/macostls"
	"github.com/dernspur/dernspur/internal/subject/mssql"
	"github.com/dernspur/dernspur/internal/subject/nodejs"
	"github.com/dernspur/dernspur/internal/subject/openssh"
	"github.com/dernspur/dernspur/internal/subject/opensslsettings"
	"github.com/dernspur/dernspur/internal/subject/oracle"
	"github.com/dernspur/dernspur/internal/subject/pptp"
	"github.com/dernspur/dernspur/internal/subject/schannel"
	"github.com/dernspur/dernspur/internal/subject/services"
	"github.com/dernspur/dernspur/internal/subject/servicesettings"
	"github.com/dernspur/dernspur/internal/subject/signingkeys"
	"github.com/dernspur/dernspur/internal/subject/ssh"
	"github.com/dernspur/dernspur/internal/subject/stackanswers"
	"github.com/dernspur/dernspur/internal/subject/tls"
	"github.com/dernspur/dernspur/internal/subject/truststore"
	"github.com/dernspur/dernspur/internal/subject/vnc"
	"github.com/dernspur/dernspur/internal/subject/vpn"
	"github.com/dernspur/dernspur/internal/subject/wincrypto"
	"github.com/dernspur/dernspur/internal/subject/winhttp"
)

// VNC and SQL Server come before TLS: they have a TLS report as well, and
// the first subject that is present gives the summary lines, so they (which
// cover the TLS report in them) must come first.
var servers = []subject.Server{
	vnc.Subject{},
	mssql.Subject{},
	tls.Subject{},
	ssh.Subject{},
	ike.Subject{},
	oracle.Subject{},
	pptp.Subject{},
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
// and their readiness parts listed. Their
// collectors are listed in the same order (a test checks).
var hosts = []subject.Host{
	installed.Subject{},
	signingkeys.Subject{},
	truststore.Subject{},
	disk.Subject{},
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
	winhttp.Subject{},
	macostls.Subject{},
	// The machine's certificates come last: their readiness parts always
	// followed every other subject's.
	machinecerts.Subject{},
	certfiles.Subject{},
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
