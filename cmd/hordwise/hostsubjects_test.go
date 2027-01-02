package main

// A safety net for adding a subject, like protocols_test.go but for the
// host report and for the list of subjects itself.
//
// A subject is added to the list (internal/subject/list) and then every
// report is expected to show it. Forgetting to give a new subject a sample
// here fails the test, so a subject cannot be left unchecked by accident:
// give it a sample.

import (
	"bytes"
	"github.com/hordwise/hordwise/internal/data/report/citrixreport"
	"github.com/hordwise/hordwise/internal/data/report/radiusreport"
	"github.com/hordwise/hordwise/internal/data/report/rdpreport"
	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/data/report/tangreport"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/certreport"
	"github.com/hordwise/hordwise/internal/data/report/cryptopolicyreport"
	"github.com/hordwise/hordwise/internal/data/report/diskreport"
	"github.com/hordwise/hordwise/internal/data/report/dotnetreport"
	"github.com/hordwise/hordwise/internal/data/report/encryptionkeyreport"
	"github.com/hordwise/hordwise/internal/data/report/gnutlsreport"
	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/kerberosreport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/nodereport"
	"github.com/hordwise/hordwise/internal/data/report/opensshreport"
	"github.com/hordwise/hordwise/internal/data/report/opensslreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/signingreport"
	"github.com/hordwise/hordwise/internal/data/report/softwarereport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/trustreport"
	"github.com/hordwise/hordwise/internal/data/report/vpnreport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/judge/readiness"
	"github.com/hordwise/hordwise/internal/render/cbom"
	"github.com/hordwise/hordwise/internal/render/output"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// hostSample is a host report holding one subject's part only. marker is
// text that comes from that part, so seeing it in an output shows the
// output drew it.
type hostSample struct {
	subject string // the subject's Name
	marker  string
	fill    func(report *machinereport.Report)
}

// unjudgedSubjects are the subjects whose facts the policy has no rule for.
var unjudgedSubjects = map[string]bool{"dotnet_framework": true,
	"openssl_settings": true, "gnutls_settings": true, "nodejs": true, "winhttp": true, "macos_tls": true, "windows_crypto": true, "packages": true}

// noReadiness are the subjects that give no readiness part: they hold facts only.
var noReadiness = map[string]bool{"windows_crypto": true, "crypto_policy": true, "kerberos": true, "smb": true, "rdp": true, "radius": true, "rustdesk": true, "citrix": true, "packages": true, "signing_keys": true, "trust_stores": true, "certificate_files": true, "tang_server": true, "encryption_keys": true}

// notInCBOM are the subjects whose facts are not in the CBOM.
var notInCBOM = map[string]bool{"winhttp": true, "macos_tls": true}

// answerOnly are the subjects that only declare an answer (subject.MachineAnswer)
// that other subjects' parts make up: they have no part of their own in the
// report, so there is nothing for a sample to fill in.
var answerOnly = map[string]bool{"tls_stacks": true, "ssh_stacks": true}

var hostSamples = []hostSample{
	{"disk", "/dev/sda3", func(r *machinereport.Report) {
		algorithm, primitives := diskreport.CipherName("aes-xts-plain64", 512)
		r.DiskEncryption = &diskreport.Encryption{Volumes: []diskreport.Volume{{
			Device: "/dev/sda3", MappedAs: "root", Format: "LUKS2", Cipher: "aes-xts-plain64", KeyBits: 512,
			Algorithm: algorithm, Primitives: primitives,
			Unlock: []diskreport.UnlockMethod{{Type: "tpm2", Detail: "bound to PCR 7", PublicKey: scalar.Yes, Primitives: []string{"P-256"}}},
		}}}
	}},
	{"tang_server", "/srv/tang/sample.jwk", func(r *machinereport.Report) {
		r.TangServer = &tangreport.Server{Folder: "/srv/tang/sample.jwk", Ports: []int{}, Keys: []tangreport.Key{{
			File: "/srv/tang/sample.jwk", Purpose: tangreport.PurposeExchange, Algorithm: "ECDH", Curve: "P-521", Bits: 521}}}
	}},
	{"openssh_server", "/etc/ssh/sample_sshd_config", func(r *machinereport.Report) {
		r.SSHServers = []opensshreport.Server{{
			Path: "/etc/ssh/sample_sshd_config", Files: []string{"/etc/ssh/sample_sshd_config"}, Program: "/usr/sbin/sshd", Version: "8.7",
			KexSetting: "ecdh-sha2-nistp256", KexSetIn: "/etc/ssh/sample_sshd_config",
			KeyEstablishment:  []settingreport.Algorithm{{Name: "ecdh-sha2-nistp256", Primitives: []string{"ECDH", "P-256"}}},
			HostKeyAlgorithms: []settingreport.Algorithm{},
			CiphersSetting:    "3des-cbc", CiphersSetIn: "/etc/ssh/sample_sshd_config", Ciphers: []settingreport.Algorithm{{Name: "3des-cbc", Primitives: []string{"3DES"}}},
			MACsSetting: "hmac-md5", MACsSetIn: "/etc/ssh/sample_sshd_config", MACs: []settingreport.Algorithm{{Name: "hmac-md5", Primitives: []string{"MD5"}}},
		}}
	}},
	{"openssh_client", "/etc/ssh/sample_config", func(r *machinereport.Report) {
		r.SSHClients = []opensshreport.Client{{
			Path: "/etc/ssh/sample_config", Files: []string{"/etc/ssh/sample_config"}, Program: "/usr/bin/ssh", Version: "8.7",
			KexSetting: "ecdh-sha2-nistp256", KexSetIn: "/etc/ssh/sample_config",
			KeyEstablishment: []settingreport.Algorithm{{Name: "ecdh-sha2-nistp256", Primitives: []string{"ECDH", "P-256"}}},
			Overrides:        []opensshreport.ClientOverride{},
			CiphersSetting:   "3des-cbc", CiphersSetIn: "/etc/ssh/sample_config", Ciphers: []settingreport.Algorithm{{Name: "3des-cbc", Primitives: []string{"3DES"}}},
			MACsSetting: "hmac-md5", MACsSetIn: "/etc/ssh/sample_config", MACs: []settingreport.Algorithm{{Name: "hmac-md5", Primitives: []string{"MD5"}}},
		}}
	}},
	{"schannel", "26193", func(r *machinereport.Report) {
		on := func(name, side string) windowsreport.SChannelEntry {
			return windowsreport.SChannelEntry{Name: name, Side: side, Status: windowsreport.StatusEnabled, Setting: "Windows default (build 26100)", Primitives: []string{"TLS-1.0"}}
		}
		r.SChannel = &windowsreport.SChannel{
			WindowsBuild: 26193, RegistryKeys: []string{"SCHANNEL"}, DLL: `C:\Windows\System32\schannel.dll`,
			Protocols:    []windowsreport.SChannelEntry{on("TLS 1.0", "server"), on("TLS 1.0", "client")},
			CipherSuites: []windowsreport.SChannelEntry{}, Groups: []windowsreport.SChannelEntry{}, SignatureSchemes: []windowsreport.SChannelEntry{},
			KeySizes: []windowsreport.SChannelKeySize{},
		}
	}},
	{"dotnet_framework", "9393", func(r *machinereport.Report) {
		r.DotNet = &dotnetreport.Framework{Version: "4.8", Settings: []dotnetreport.Setting{
			{Runtime: "v4.0.30319", Programs: "64-bit", SystemDefaultTLSVersions: "9393", SchUseStrongCrypto: "0"}}}
	}},
	{"windows_crypto", "bcryptprimitives.dll", func(r *machinereport.Report) {
		r.WindowsCrypto = &windowsreport.Crypto{
			SystemFiles:   []windowsreport.File{{Name: "bcryptprimitives.dll", Path: `C:\Windows\System32\bcryptprimitives.dll`, Version: "10.0.26100.1", Role: "CNG"}},
			CNGAlgorithms: []windowsreport.CNGAlgorithm{{Name: "RSA", Kind: "encryption"}},
		}
	}},
	{"service_settings", "sample.conf", func(r *machinereport.Report) {
		r.ServiceSettings = []servicereport.Setting{{Service: "nginx", Programs: []string{"nginx"},
			File: "/etc/nginx/sample.conf", Line: 3, Name: "ssl_protocols", Value: "TLSv1.1 TLSv1.2"}}
	}},
	{"openssl_settings", "sample-run.cnf", func(r *machinereport.Report) {
		r.RunningOpenSSLConfigs = []opensslreport.RunningConfig{{Path: "/srv/sample-run.cnf", Programs: []string{"sample-app"},
			Read: true, Settings: []string{"Groups = X25519"}, DefaultSettings: []string{"Groups = X25519"}}}
	}},
	{"gnutls_settings", "sample-gnutls", func(r *machinereport.Report) {
		r.RunningGnuTLSConfigs = []gnutlsreport.Config{{Path: "/srv/sample-gnutls", Programs: []string{"sample-app"},
			Read: true, Settings: []string{"default-priority-string = NORMAL"}}}
	}},
	{"nodejs", "sample-node", func(r *machinereport.Report) {
		r.NodePrograms = []nodereport.Program{{Path: "/srv/sample-node", Option: "--tls-max-v1.2"}}
	}},
	{"openssl_settings", "sample-main.cnf", func(r *machinereport.Report) {
		r.OpenSSLConfigs = []opensslreport.Config{{Path: "/srv/sample-main.cnf", Libraries: []string{},
			DefaultSettings: []string{"Groups = X25519"}}}
	}},
	{"services", "sample-web", func(r *machinereport.Report) {
		r.ServiceCheck = &servicereport.Check{Services: []servicereport.Service{{
			Port: 8443, Address: "127.0.0.1", Programs: []string{"sample-web"}, ProtocolName: "HTTPS (TLS)",
			TLS: &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true, Primitives: []string{"TLS-1.2"}}}},
		}}}
	}},
	{"kerberos", "SAMPLE.REALM", func(r *machinereport.Report) {
		r.Kerberos = []kerberosreport.Setting{{Name: kerberosreport.Keys, File: "/etc/krb5kdc/kdc.conf", Realm: "SAMPLE.REALM",
			Types: []settingreport.Algorithm{{Name: "arcfour-hmac", Primitives: []string{"RC4", "HMAC-MD5"}}}}}
	}},
	{"smb", "SMB 1", func(r *machinereport.Report) {
		r.SMB = []smbreport.Side{{Server: true, Versions: []settingreport.Algorithm{{Name: smbreport.Version1, Primitives: []string{"MD5"}}}, Ciphers: []settingreport.Algorithm{}}}
	}},
	{"rdp", "RC4 with 40-bit keys", func(r *machinereport.Report) {
		r.RemoteDesktop = &rdpreport.Settings{Port: 3389, Ciphers: []settingreport.Algorithm{rdpreport.RC4With40}}
	}},
	{"radius", "MS-CHAP v2", func(r *machinereport.Report) {
		r.RADIUS = &radiusreport.Server{File: "ias.xml", Policies: []radiusreport.Policy{{Name: "Sample policy", Allows: true, Methods: []settingreport.Algorithm{radiusreport.Method(4)}}}}
	}},
	{"citrix", "TLS 1.0", func(r *machinereport.Report) {
		r.Citrix = &citrixreport.Settings{TLS: true, Port: 443, OldestVersion: "TLS 1.0", SuiteSet: "COM", Versions: []settingreport.Algorithm{{Name: "TLS 1.0", Primitives: []string{"TLS-1.0"}}},
			CipherSuites: []settingreport.Algorithm{{Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", Primitives: []string{"ECDHE", "RSA", "AES-128", "CBC", "HMAC-SHA-1"}}}}
	}},
	{"rustdesk", "XSalsa20-Poly1305", func(r *machinereport.Report) {
		r.RustDesk = &rustdeskreport.Machine{Session: rustdeskreport.SessionAlgorithms(), Settings: []rustdeskreport.Settings{}, Keys: []rustdeskreport.Key{}}
	}},
	{"winhttp", "WinHTTP (64-bit programs)", func(r *machinereport.Report) {
		r.WinHTTP = []windowsreport.WinHTTPSetting{{Programs: "64-bit", Protocols: []string{"TLS 1.0", "TLS 1.2"}}}
	}},
	{"macos_tls", "macOS 26.7.3", func(r *machinereport.Report) {
		r.Machine.OS, r.Machine.OSVersion = "darwin", "26.7.3"
	}},
	{"crypto_policy", "SAMPLE-POLICY", func(r *machinereport.Report) {
		r.CryptoPolicy = &cryptopolicyreport.Policy{
			Name: "SAMPLE-POLICY", Files: []string{"/etc/crypto-policies/state/current"},
			TLSVersions:               []settingreport.Algorithm{{Name: "TLS 1.2", Primitives: []string{"TLS-1.2"}}},
			TLSGroups:                 []settingreport.Algorithm{{Name: "secp256r1", Primitives: []string{"ECDH", "P-256"}}},
			TLSSignatureSchemes:       []settingreport.Algorithm{},
			SSHServerKeyEstablishment: []settingreport.Algorithm{{Name: "ecdh-sha2-nistp256", Primitives: []string{"ECDH", "P-256"}}},
			SSHServerHostKeys:         []settingreport.Algorithm{},
		}
	}},
	{"packages", "Sample Crypto Tool", func(r *machinereport.Report) {
		r.PackageManager = "Windows installed programs"
		r.Packages = []softwarereport.Package{{Manager: "windows", Name: "Sample Crypto Tool", Version: "1.0", Publisher: "Example Ltd"}}
	}},
	{"signing_keys", "Sample Signing Key", func(r *machinereport.Report) {
		r.SigningKeys = []signingreport.Key{{
			Manager: "apt", Name: "Sample Signing Key", Algorithm: "RSA", Bits: 3072, Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
			TrustedBy: []signingreport.KeySource{{File: "/usr/share/keyrings/sample.gpg"}},
		}}
	}},
	{"trust_stores", "Sample Local Root CA", func(r *machinereport.Report) {
		r.TrustStores = []trustreport.Store{{
			Kind: "system", Path: "/etc/ssl/certs/ca-certificates.crt", AlsoAt: []string{}, UsedBy: []string{}, AddedLocally: 1,
			Roots: []trustreport.Root{{
				Subject: "CN=Sample Local Root CA", SHA256Fingerprint: "00ff", SignatureAlgorithm: "SHA256-RSA",
				NotBefore: r.ScanStarted.AddDate(-1, 0, 0), NotAfter: r.ScanStarted.AddDate(5, 0, 0),
				PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 1024}, Source: trustreport.SourceAddedLocally,
			}},
		}}
	}},
	{"machine_certificates", "sample.example.com", func(r *machinereport.Report) {
		r.Certificates = []certreport.MachineCertificate{{
			Store: "/etc/ssl/private/sample.pem", Owner: "machine", Subject: "CN=sample.example.com", Issuer: "CN=sample.example.com",
			NotBefore: r.ScanStarted.AddDate(-1, 0, 0), NotAfter: r.ScanStarted.AddDate(1, 0, 0), SelfSigned: true,
			SHA256Fingerprint: "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9", PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048},
			SignatureAlgorithm: "SHA256-RSA", KeyLocation: "/etc/ssl/private/sample.key", Chain: []certreport.Link{}, UsedBy: []certreport.Service{},
			PostQuantum: machinereport.ReadyNo, Why: "key RSA 2048 bits classical",
		}}
	}},
	{"encryption_keys", "sample-person", func(r *machinereport.Report) {
		r.EncryptionKeys = []encryptionkeyreport.Key{{File: "/home/sample-person/keys.txt", Line: 1, Owner: "user sample-person",
			Program: encryptionkeyreport.ProgramAge, Use: encryptionkeyreport.UseEncryption, Algorithm: "X25519"}}
	}},
	{"certificate_files", "Sample File Certificate", func(r *machinereport.Report) {
		key := certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 1024}
		r.CertificateFiles = []certreport.CertificateFile{{
			Path: "/srv/sample/server.crt", Owner: "machine", Format: "PEM", Subject: "CN=Sample File Certificate", Issuer: "CN=Sample File Certificate",
			NotBefore: r.ScanStarted.AddDate(-1, 0, 0), NotAfter: r.ScanStarted.AddDate(1, 0, 0), SelfSigned: true,
			SHA256Fingerprint: "0a1b2c", PublicKey: &key, SignatureAlgorithm: "SHA256-RSA", PrivateKey: "/srv/sample/server.key",
		}}
	}},
	{"vpn", "strongSwan connection office", func(r *machinereport.Report) {
		r.VPN = &vpnreport.Settings{
			IPsec: []vpnreport.IPsecConnection{{
				Software: "strongSwan", Name: "office", File: "/etc/swanctl/swanctl.conf", IKEVersion: "IKEv2",
				Proposals: "aes256-sha256-modp2048", ProposalsSetIn: "/etc/swanctl/swanctl.conf",
				KeyEstablishment: []ikereport.AlgorithmReport{ikereport.DescribeKeyEstablishment(14)},
				PostQuantum:      machinereport.ReadyNo, Why: "no ML-KEM in its proposals",
			}},
			WireGuard: []vpnreport.WireGuardTunnel{{
				Name: "wg0", File: "/etc/wireguard/wg0.conf", Source: "wg-quick", Peers: 1,
				KeyEstablishment: []settingreport.Algorithm{{Name: "Curve25519", Primitives: []string{"X25519"}}},
			}},
		}
	}},
}

func emptyHost() *machinereport.Report {
	return &machinereport.Report{Machine: machinereport.Machine{HostName: "box.example", OS: "linux"}}
}

// TestEverySubjectHasASample fails when a subject is in the list but no
// sample fills in its part.
func TestEverySubjectHasASample(t *testing.T) {
	for _, s := range list.All().Hosts {
		if answerOnly[s.Name()] {
			continue
		}
		found := false
		for _, sample := range hostSamples {
			report := emptyHost()
			sample.fill(report)
			found = found || (sample.subject == s.Name() && s.Present(report))
		}
		if !found {
			t.Errorf("host subject %q has no sample in hostsubjects_test.go: add one", s.Name())
		}
	}
	for _, s := range list.All().Servers {
		found := false
		for _, sample := range serverSamples {
			report := emptyServer()
			sample.fill(report)
			found = found || s.Present(report)
		}
		if !found {
			t.Errorf("server subject %q has no sample in protocols_test.go: add one", s.Name())
		}
	}
}

func TestHostSubjectsReachEveryReport(t *testing.T) {
	for _, sample := range hostSamples {
		t.Run(sample.subject, func(t *testing.T) {
			report := emptyHost()
			sample.fill(report)
			// Judge and assess first, as a scan and hordwise report do.
			report.PQReadiness = readiness.Assess(list.All(), report)
			report.Verdicts = policy.Default(list.All()).JudgeHost(report)
			bare := emptyHost()
			bare.PQReadiness = readiness.Assess(list.All(), bare)
			bare.Verdicts = policy.Default(list.All()).JudgeHost(bare)

			for name, write := range map[string]func(*bytes.Buffer, *machinereport.Report) error{
				"text": func(b *bytes.Buffer, r *machinereport.Report) error { return output.WriteHostText(list.All(), b, r) },
				"Markdown": func(b *bytes.Buffer, r *machinereport.Report) error {
					return output.WriteHostMarkdown(list.All(), b, r)
				},
				"HTML": func(b *bytes.Buffer, r *machinereport.Report) error { return output.WriteHostHTML(list.All(), b, r) },
			} {
				var empty, filled bytes.Buffer
				if err := write(&empty, bare); err != nil {
					t.Fatal(err)
				}
				if err := write(&filled, report); err != nil {
					t.Fatal(err)
				}
				checkMarker(t, name+" report", sample.marker, empty.String(), filled.String())
			}
			if !notInCBOM[sample.subject] {
				checkMarker(t, "CBOM", sample.marker, asJSON(t, cbom.BuildHost(list.All(), bare)), asJSON(t, cbom.BuildHost(list.All(), report)))
			}

			if !unjudgedSubjects[sample.subject] && !strings.Contains(asJSON(t, report.Verdicts), `classification":"`) {
				t.Error("JudgeHost: nothing was judged")
			}
			protocol := ""
			for _, s := range list.All().Hosts {
				if s.Name() == sample.subject {
					protocol = s.ReadinessAnswer().Protocol
					if _, concluding := s.(subject.Concluding); concluding {
						protocol = machinereport.AnswerTLS // worked out from the other parts
					}
					if stacked, ok := s.(subject.Stacked); ok {
						// Counted with the machine's TLS or SSH software.
						if parts := stacked.Stacks(report); len(parts) > 0 {
							protocol = parts[0].Protocol
						}
					}
				}
			}
			parts := 0
			for _, part := range report.PQReadiness.Parts {
				if part.Protocol == protocol {
					parts++
				}
			}
			if parts == 0 && !noReadiness[sample.subject] {
				t.Error("readiness: the subject gave no part")
			}
		})
	}
}

// TestFindingsAreNotListedTwice checks that a finding a subject shows in its
// own section is not listed again under OTHER NON-COMPLIANT FINDINGS
// (subject.Showing).
func TestFindingsAreNotListedTwice(t *testing.T) {
	for _, sample := range hostSamples {
		t.Run(sample.subject, func(t *testing.T) {
			report := emptyHost()
			sample.fill(report)
			report.PQReadiness = readiness.Assess(list.All(), report)
			report.Verdicts = policy.Default(list.All()).JudgeHost(report)
			var text bytes.Buffer
			if err := output.WriteHostText(list.All(), &text, report); err != nil {
				t.Fatal(err)
			}
			if _, again, found := strings.Cut(text.String(), "OTHER NON-COMPLIANT FINDINGS"); found {
				t.Errorf("findings listed a second time:%s", again)
			}
		})
	}
}
