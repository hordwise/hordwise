package machinereport

import (
	"time"

	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/citrixreport"
	"github.com/hordwise/hordwise/internal/data/report/coverage"
	"github.com/hordwise/hordwise/internal/data/report/cryptopolicyreport"
	"github.com/hordwise/hordwise/internal/data/report/diskreport"
	"github.com/hordwise/hordwise/internal/data/report/dotnetreport"
	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/gnutlsreport"
	"github.com/hordwise/hordwise/internal/data/report/goreport"
	"github.com/hordwise/hordwise/internal/data/report/javareport"
	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/kerberosreport"
	"github.com/hordwise/hordwise/internal/data/report/nodereport"
	"github.com/hordwise/hordwise/internal/data/report/opensshreport"
	"github.com/hordwise/hordwise/internal/data/report/opensslreport"
	"github.com/hordwise/hordwise/internal/data/report/radiusreport"
	"github.com/hordwise/hordwise/internal/data/report/rdpreport"
	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/signingreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
	"github.com/hordwise/hordwise/internal/data/report/tangreport"
	"github.com/hordwise/hordwise/internal/data/report/trustreport"
	"github.com/hordwise/hordwise/internal/data/report/vpnreport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
)

// Report is the result of scanning one machine. Its JSON form is what
// "hordwise host --format json" prints and what the results file stores.
type Report struct {
	// Verdicts is what the policy says about this report. The policy makes
	// it and never changes the report itself; the writers read both.
	Verdicts *judgement.Report `json:"-"`

	// Trust says which algorithms count as post-quantum for PQReadiness, with
	// what the policy file does not trust taken away. Package judge sets it.
	Trust judgement.Trust `json:"-"`

	// Machine describes the machine that was scanned.
	Machine Machine `json:"machine"`

	ScanStarted         time.Time `json:"scan_started"`
	ScanDurationSeconds float64   `json:"scan_duration_seconds"`

	// PQReadiness sums up whether this machine's TLS and SSH can use
	// post-quantum key exchange, and why (package judge/readiness). nil until
	// they are worked out (package judge).
	PQReadiness *PQReadiness `json:"-"`

	// ReadinessFacts are what PQReadiness is worked out from that the
	// rest of the report does not say (facts.go).
	ReadinessFacts *ReadinessFacts `json:"readiness_facts"`

	// Running says what could be seen of the programs running during the
	// scan (inuse.go). nil if they were not read.
	Running *RunningPrograms `json:"running"`

	// ContainerFolders says which folders in the paths above belong to a
	// container or image (containers.go).
	ContainerFolders []ContainerFolder `json:"container_folders"`

	// TPM is the machine's security chip (host/tpm). nil if none was seen.
	TPM *diskreport.TPM `json:"tpm"`

	// DiskEncryption lists encrypted volumes. nil where
	// this is not looked for (anything but Linux and Windows).
	DiskEncryption *diskreport.Encryption `json:"disk_encryption"`

	// TangServer is the machine's Tang server, which unlocks the disks of other machines; nil
	// if there is none.
	TangServer *tangreport.Server `json:"tang_server"`

	// EncryptionKeys are the private keys of GnuPG, age and SOPS that can open encrypted files
	// and messages.
	EncryptionKeys []encryptionkeyreport.Key `json:"encryption_keys"`

	// VPN is what the machine's VPN settings say: strongSwan,
	// Libreswan and WireGuard. nil where none were found, and on Windows.
	VPN *vpnreport.Settings `json:"vpn"`

	// VPNSoftware is the VPN software found (strongSwan, Libreswan, Tailscale, NetBird),
	// whether or not any connection is set up. Empty on Windows.
	VPNSoftware []vpnreport.Program `json:"vpn_software"`

	// Libraries lists the cryptographic libraries found, sorted by name.
	Libraries []softwarereport.Library `json:"libraries"`

	// PackageManager names the package manager asked about packages
	// ("rpm"), or is empty if none supported was found. Packages lists
	// the cryptography packages installed that do not already appear as
	// a library's package (OpenSSH, crypto-policies and the like).
	PackageManager string                   `json:"package_manager"`
	Packages       []softwarereport.Package `json:"packages"`

	// FIPSMode says whether the system runs in FIPS mode: true, false or
	// null for not known (from the Linux kernel; in a container, the host's).
	FIPSMode scalar.Tri `json:"fips_mode"`

	// CryptoPolicy is Red Hat's system-wide crypto policy, if the system
	// has one.
	CryptoPolicy *cryptopolicyreport.Policy `json:"crypto_policy"`

	// ContainerCryptoPolicies are those of images and running containers.
	ContainerCryptoPolicies []cryptopolicyreport.InContainers `json:"container_crypto_policies"`

	// ContainerTrustStores are the trust stores of images and containers, by the
	// fingerprints of their roots. ContainerRoots describes those roots that no list in
	// TrustStores has, and those added locally in an image or container.
	ContainerTrustStores []trustreport.InContainers `json:"container_trust_stores"`
	ContainerRoots       []trustreport.Root         `json:"container_roots"`

	// SSHServers are the OpenSSH server settings files found.
	SSHServers []opensshreport.Server `json:"ssh_servers"`
	// SSHClients are the OpenSSH clients found, with their ssh_config.
	SSHClients []opensshreport.Client `json:"ssh_clients"`
	// ContainerSSH are the OpenSSH servers and clients in images and containers.
	ContainerSSH []opensshreport.InContainers `json:"container_ssh"`

	// OpenSSLConfigs describes the openssl.cnf file of each OpenSSL found
	// (usually just one).
	OpenSSLConfigs []opensslreport.Config `json:"openssl_configs"`

	// RunningOpenSSLConfigs are the configuration files running programs
	// were started with (OPENSSL_CONF, or Node.js's --openssl-config), in place
	// of openssl.cnf.
	RunningOpenSSLConfigs []opensslreport.RunningConfig `json:"running_openssl_configs"`

	// GnuTLSConfig is the system's own settings file of GnuTLS, nil if there is none, and
	// RunningGnuTLSConfigs those that running programs were started with in its place
	// (GNUTLS_SYSTEM_PRIORITY_FILE).
	GnuTLSConfig         *gnutlsreport.Config  `json:"gnutls_config"`
	RunningGnuTLSConfigs []gnutlsreport.Config `json:"running_gnutls_configs"`

	// ContainerGnuTLSConfigs are the system's own settings files of the images and
	// containers that have GnuTLS. It is nil if they were not looked for, and empty if
	// there are none.
	ContainerGnuTLSConfigs []gnutlsreport.InContainers `json:"container_gnutls_configs"`

	// NodePrograms are the running Node.js programs with an option that
	// switches TLS 1.3 off.
	NodePrograms []nodereport.Program `json:"node_programs"`

	// ContainerOpenSSLConfigs are the openssl.cnf files of images and
	// containers, where they change every TLS connection.
	ContainerOpenSSLConfigs []opensslreport.ContainerConfig `json:"container_openssl_configs"`

	// OpenSSLProviders are the OpenSSLs, of the machine and of images, whose openssl.cnf
	// switches on a provider that is not OpenSSL's own.
	OpenSSLProviders []opensslreport.AddedProvider `json:"openssl_providers"`

	// OpenSSLFIPSOnly are the OpenSSLs, of the machine and of images, whose openssl.cnf
	// leaves them only their FIPS provider's algorithms.
	OpenSSLFIPSOnly []opensslreport.FIPSOnly `json:"openssl_fips_only"`

	// SChannel is what Windows' own TLS allows, and WindowsCrypto
	// describes Windows' cryptography files and the algorithms CNG
	// offers. Both are absent on other systems.
	SChannel *windowsreport.SChannel `json:"schannel"`

	// Kerberos are the encryption types that Kerberos's own settings name.
	Kerberos []kerberosreport.Setting `json:"kerberos"`

	// SMB are the two sides of Windows' file sharing, or Samba's server, and what each allows.
	SMB []smbreport.Side `json:"smb"`

	// RemoteDesktop is what a client can use to connect to Windows' Remote Desktop. nil if it is off,
	// and on other systems.
	RemoteDesktop *rdpreport.Settings `json:"remote_desktop"`

	// Citrix is what the settings of Citrix's agent say about TLS (Windows). nil if it is not there.
	Citrix *citrixreport.Settings `json:"citrix"`

	// RADIUS is Windows' RADIUS server. nil if there is none, or it is off or could not be read.
	RADIUS *radiusreport.Server `json:"radius"`

	// RustDesk is what the machine has of RustDesk, which shares its screen. nil if there is nothing.
	RustDesk *rustdeskreport.Machine `json:"rustdesk"`

	// DotNet is the .NET Framework and its TLS settings (Windows).
	DotNet *dotnetreport.Framework `json:"dotnet_framework"`
	// WinHTTP lists DefaultSecureProtocols where it is set (Windows).
	WinHTTP []windowsreport.WinHTTPSetting `json:"winhttp"`
	// ServiceCheck is what connecting to the machine's own services found;
	// nil unless that was asked for (--probe-services).
	ServiceCheck *servicereport.Check `json:"service_check"`
	// ServiceSettings are the TLS settings of the installed services that are
	// read (Linux and FreeBSD).
	ServiceSettings []servicereport.Setting `json:"service_settings"`
	WindowsCrypto   *windowsreport.Crypto   `json:"windows_crypto"`

	// TrustStores lists the lists of trusted certificate authorities: the
	// system's own, and each OpenSSL's default CA file and folder (stores
	// with the same certificates are listed once), or on Windows the
	// machine's registry stores. RefusedCAs lists the CAs refused on purpose.
	TrustStores []trustreport.Store `json:"trust_stores"`

	// Certificates are the certificates the machine holds for its own use
	// (Windows: the Personal, WebHosting and Remote Desktop stores), with
	// where their private keys are and whether their chains are
	// post-quantum.
	Certificates []certreport.MachineCertificate `json:"certificates"`
	RefusedCAs   []trustreport.RefusedCAs        `json:"refused_cas"`

	// CertificateFiles and KeyFiles are the certificates and private keys
	// the disk search found in files, an inventory beyond what the
	// machine presents; FilesLeftOut counts the files left out, by why
	//. Private keys are described from their public part
	// only.
	CertificateFiles []certreport.CertificateFile `json:"certificate_files"`
	KeyFiles         []certreport.KeyFile         `json:"key_files"`
	FilesLeftOut     []certreport.FilesLeftOut    `json:"certificate_files_left_out"`

	// StoreCertificates are the certificates in the machine's other
	// Windows certificate stores (Intermediate Certification
	// Authorities, Trusted Publishers...), the same inventory; those
	// listed elsewhere in the report are counted in
	// StoreCertificatesLeftOut.
	StoreCertificates        []certreport.CertificateFile `json:"store_certificates"`
	StoreCertificatesLeftOut []certreport.StoreLeftOut    `json:"store_certificates_left_out"`

	// SigningKeys are the keys the package managers trust to sign
	// packages (apt, rpm, FreeBSD's pkg, apk, pacman, Flatpak), and UnsignedRepositories the
	// repositories whose packages are accepted without a signature ("trusted=yes" for
	// apt, "gpgcheck=0" for rpm, no "signature_type" for pkg,
	// "allow-untrusted" for apk, "SigLevel = Never" for pacman, "gpg-verify=false" for Flatpak).
	// SecureBoot is Secure Boot's state and keys. Both are graded as
	// "software-signing" keys.
	SigningKeys          []signingreport.Key       `json:"software_signing_keys"`
	UnsignedRepositories []string                  `json:"unsigned_repositories"`
	SecureBoot           *signingreport.SecureBoot `json:"secure_boot"`
	// ImageSigning is which container images the machine accepts, and the keys their
	// signatures are checked with; nil if no settings say (Podman's policy.json).
	ImageSigning *signingreport.ImageSigning `json:"image_signing"`
	// KernelKeys is how Linux checks the modules it loads, and the keys
	// its keyrings trust.
	KernelKeys *signingreport.KernelKeys `json:"kernel_keys"`

	// Java lists the Java installations found, with the security
	// settings in force for each.
	Java []javareport.Installation `json:"java"`

	// The disk search's own finds: Go programs, and cryptography
	// libraries inside Java archives. (Libraries and Java installations it
	// finds are added to the lists above, found_by "disk search".)
	// DiskSearch says what was searched.
	GoPrograms     []goreport.Program     `json:"go_programs"`
	DotNetPrograms []dotnetreport.Program `json:"dotnet_programs"`
	JavaLibraries  []javareport.Library   `json:"java_libraries"`
	DiskSearch     *DiskSearch            `json:"disk_search"`

	// Notes explain the results; Problems are things that went wrong
	// during the scan (files that could not be read, and so on). Neither
	// stops the scan.
	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// FilesNotRead are the files that could not be read, while the scan runs. At its
	// end they become Problems, one for each reason (package scan/host/problem).
	FilesNotRead []FileNotRead `json:"-"`

	// Coverage says how much the scan covered.
	Coverage *coverage.Host `json:"coverage"`
}

// FileNotRead is a file that the scan could not read: why, and whether the system
// refused it permission.
type FileNotRead struct {
	Path, Cause string
	Refused     bool
}

// AdministratorOf is what the account that can read everything is called on an
// operating system (Machine.OS): "root", or "administrator" on Windows.
func AdministratorOf(system string) string {
	if system == "windows" {
		return "administrator"
	}
	return "root"
}

// NotAdministrator says that a scan was not run as the account that can read
// everything on an operating system (Machine.OS), and what to do.
func NotAdministrator(system string) string {
	account := AdministratorOf(system)
	return "Hordwise was not run as " + account + ", which means that this report may be incomplete. For a complete report, run Hordwise as " + account + "."
}

// Machine describes the scanned machine.
type Machine struct {
	// HostName is the machine's name (or the name given with --machine).
	HostName string `json:"host_name"`

	// MachineID identifies the machine without clashing, as in the
	// results file (see results/machine.go), and MachineIDSource says
	// where it came from: system, mac, hostname or option.
	MachineID       string `json:"machine_id,omitempty"`
	MachineIDSource string `json:"machine_id_source,omitempty"`

	// OS is Go's short name for the operating system ("linux",
	// "windows", "darwin", "freebsd"), and Architecture the processor
	// type ("amd64", "arm64").
	OS           string `json:"os"`
	Architecture string `json:"architecture"`

	// OSName is the operating system's full name, for example "Red Hat
	// Enterprise Linux 9.9 (Plow)" or "Windows Server 2022 Standard".
	// OSID and OSVersion are its short identity and version, for example
	// "rhel" and "9.9" (from /etc/os-release on Linux and FreeBSD).
	OSName    string `json:"os_name"`
	OSID      string `json:"os_id,omitempty"`
	OSVersion string `json:"os_version,omitempty"`

	// Addresses lists the machine's own IP addresses (not loopback or
	// link-local ones), so an environment CBOM can later connect this
	// machine with network scans of the same addresses.
	Addresses []string `json:"addresses"`

	// InternalAddresses are those of Addresses that are on networks inside
	// the machine, for containers or virtual machines (bridges.go).
	InternalAddresses []string `json:"internal_addresses"`

	// Administrator says whether the scan ran with administrator (root)
	// rights: true, false or null for not known. Without them some files cannot
	// be read, and the results may be incomplete.
	Administrator scalar.Tri `json:"administrator"`
}

// DiskSearch says what the disk search covered.
type DiskSearch struct {
	Started []string `json:"started"`
	Skipped []string `json:"skipped"`

	Folders int     `json:"folders"`
	Files   int     `json:"files"`
	Seconds float64 `json:"seconds"`

	// Folders and archives that could not be read, with some examples. An
	// archive read only in part (more packed inside it than is unpacked)
	// counts as not read.
	FoldersNotRead  int      `json:"folders_not_read"`
	NotReadExamples []string `json:"not_read_examples"`
	ArchivesNotRead int      `json:"archives_not_read"`

	// LinkFiles is how many programs and libraries were read for the
	// libraries they need (package linking), LinkSeconds how long finding
	// those libraries took after the search, and WholeDisk whether the
	// whole machine was searched: only then does a library that nothing
	// links mean anything.
	LinkFiles   int     `json:"link_files"`
	LinkSeconds float64 `json:"link_seconds"` // finding the libraries, after the search
	WholeDisk   bool    `json:"whole_disk"`
}

// FIPSText says whether the system runs in FIPS mode: "on", "off", "unknown", or "none"
// on FreeBSD, which has no such mode for the whole system.
func (r *Report) FIPSText() string {
	if r.FIPSMode == scalar.Unknown && (r.Machine.OS == "freebsd" || r.Machine.OS == "darwin") {
		return "none"
	}
	return r.FIPSMode.OnOff()
}
