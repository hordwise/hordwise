// Package collectors is the list of what reads this machine: the one place that names the
// collectors.
//
// A collector fills a part of the report, and is a package of its own in this folder. The
// subject or finder of the same name (package subject) judges, draws and exports that
// part. The report's types are all that the two share: neither imports the other, and a
// program that only judges saved results needs no collector.
//
// What a collector may do is in package collecting: read facts (Collecting), take part in
// the disk search (Recogniser, Searcher), be told what is running (AfterRunning, Started),
// say which ports to connect to (Probing), say which files are its own and take the
// packages that own them (Filed, Folders, Watched, Owned, Owning).
//
// A collector may use another collector: the certificate files leave out what the
// trust stores hold.
package collectors

import (
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/certfiles"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/citrix"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/cryptopolicy"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/disk"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/dotnet"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/dotnetprog"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/encryptionkeys"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/gnutlssettings"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/goprog"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/java"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/kerberos"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/libraries"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/machinecerts"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/nodejs"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/openssh"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/opensslsettings"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/radius"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/rdp"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/rustdesk"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/schannel"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/services"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/servicesettings"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/signingkeys"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/smb"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/tang"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/truststore"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/vpn"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/wincrypto"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/winhttp"
)

// finders are the kinds of thing the disk search finds, in the order a file is offered to
// them and what they found is listed.
var finders = []collecting.Reader{
	{Name: "library", Collector: libraries.Collector{}},
	{Name: "java", Collector: java.Installations{}},
	{Name: "java_library", Collector: java.Libraries{}},
	{Name: "dotnet_program", Collector: dotnetprog.Collector{}}, // before goprog, which is offered what is left
	{Name: "go_program", Collector: goprog.Collector{}},
	{Name: "openssh_in_containers", Collector: openssh.Containers{}},
}

// parts each read one part of the report, in the order that notes and problems are
// listed. They are not collected in this order: what each says it needs
// (collecting.Needing) comes first.
var parts = []collecting.Reader{
	{Name: "signing_keys", Collector: signingkeys.Collector{}},
	{Name: collecting.TrustStores, Collector: truststore.Collector{}},
	{Name: "disk", Collector: disk.Collector{}},
	{Name: "tang_server", Collector: tang.Collector{}},
	{Name: "crypto_policy", Collector: cryptopolicy.Collector{}},
	{Name: "openssh_server", Collector: openssh.Server{}},
	{Name: "openssh_client", Collector: openssh.Client{}},
	{Name: "vpn", Collector: vpn.Collector{}},
	{Name: collecting.SChannel, Collector: schannel.Collector{}},
	{Name: "windows_crypto", Collector: wincrypto.Collector{}},
	{Name: collecting.DotNetFramework, Collector: dotnet.Collector{}},
	{Name: "kerberos", Collector: kerberos.Collector{}},
	{Name: "smb", Collector: smb.Collector{}},
	{Name: "rdp", Collector: rdp.Collector{}},
	{Name: "citrix", Collector: citrix.Collector{}},
	{Name: "radius", Collector: radius.Collector{}},
	{Name: "rustdesk", Collector: rustdesk.Collector{}},
	{Name: "winhttp", Collector: winhttp.Collector{}},
	{Name: collecting.MachineCertificates, Collector: machinecerts.Collector{}},
	{Name: "certificate_files", Collector: certfiles.Collector{}},
	{Name: collecting.EncryptionKeys, Collector: encryptionkeys.Collector{}},
	{Name: "service_settings", Collector: servicesettings.Collector{}},
	{Name: "openssl_settings", Collector: opensslsettings.Collector{}},
	{Name: "gnutls_settings", Collector: gnutlssettings.Collector{}},
	{Name: "nodejs", Collector: nodejs.Collector{}},
	{Name: "services", Collector: services.Collector{}},
}

// All are all the collectors there are.
func All() collecting.Set { return collecting.Set{Finders: finders, Parts: parts} }
