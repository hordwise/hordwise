package main

// Whole reports of servers and clients of each protocol, compared with stored
// copies as in fullreport_test.go (which says how to write them again).

import (
	"strings"
	"testing"
	"time"

	"github.com/hordwise/hordwise/internal/data/report/citrixreport"
	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/oraclereport"
	"github.com/hordwise/hordwise/internal/data/report/pptpreport"
	"github.com/hordwise/hordwise/internal/data/report/rdpreport"
	"github.com/hordwise/hordwise/internal/data/report/rustdeskreport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
	"github.com/hordwise/hordwise/internal/data/report/spicereport"
	"github.com/hordwise/hordwise/internal/data/report/sshreport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/vncreport"
	"github.com/hordwise/hordwise/internal/judge"
	"github.com/hordwise/hordwise/internal/judge/policy"
	"github.com/hordwise/hordwise/internal/render/cbom"
	"github.com/hordwise/hordwise/internal/subject/list"
)

// sshAlgorithm is an SSH algorithm of a report, with its description.
func sshAlgorithm(name, description string, primitives ...string) sshreport.AlgorithmReport {
	return sshreport.AlgorithmReport{Name: name, Description: description, Primitives: primitives}
}

// The SSH lists the server and the client below have in common.
var (
	sshKex = []sshreport.AlgorithmReport{
		{Name: "mlkem768x25519-sha256", Type: sshreport.TypeHybridMLKEM, Primitives: []string{"ML-KEM-768", "X25519", "SHA-256"}},
		{Name: "diffie-hellman-group14-sha1", Type: sshreport.TypeFiniteField, Primitives: []string{"FFDH-2048", "SHA-1"}}}
	sshHostAlgorithms = []sshreport.AlgorithmReport{sshAlgorithm("ssh-ed25519", "", "Ed25519"), sshAlgorithm("ssh-rsa", "", "RSA", "SHA-1")}
	sshCiphers        = []sshreport.AlgorithmReport{sshAlgorithm("aes256-gcm@openssh.com", "AES-256 in GCM mode", "AES-256", "GCM"),
		{Name: "3des-cbc", Description: "3DES in CBC mode", Direction: "server to client only", Primitives: []string{"3DES", "CBC"}}}
	sshMACs    = []sshreport.AlgorithmReport{sshAlgorithm("hmac-sha2-256", "HMAC-SHA-256", "HMAC-SHA-256"), sshAlgorithm("hmac-md5", "HMAC-MD5", "HMAC-MD5")}
	sshNone    = []sshreport.AlgorithmReport{sshAlgorithm("none", "no compression")}
	sshMarkers = []sshreport.AlgorithmReport{sshAlgorithm("kex-strict-s-v00@openssh.com", "strict key exchange")}
)

// ike describes an IKE algorithm.
func ike(name string, id int, primitives ...string) ikereport.AlgorithmReport {
	return ikereport.AlgorithmReport{Name: name, ID: id, Primitives: primitives}
}

// protocolServers are servers of each protocol, with every part of the report
// filled in.
func protocolServers() map[string]func(r *netreport.Service) {
	yes, no := true, false
	groups := []ikereport.AlgorithmReport{ikereport.DescribeKeyEstablishment(20), ikereport.DescribeKeyEstablishment(2)}
	aes := []ikereport.AlgorithmReport{ike("AES-CBC, 256-bit key", 12, "AES-256", "CBC"), ike("3DES", 3, "3DES", "CBC")}
	return map[string]func(r *netreport.Service){
		"ike": func(r *netreport.Service) {
			r.IKE = &ikereport.Report{IKEv2Supported: true, IKEv1: "detected", IKEv1Detected: true, KeyEstablishment: groups,
				PostQuantumKeyEstablishment: []ikereport.AlgorithmReport{ikereport.DescribeKeyEstablishment(36)}, PostQuantumRequired: &no, PostQuantumPreferred: &yes,
				Encryption: aes, PRF: []ikereport.AlgorithmReport{ike("HMAC-SHA-256", 5, "HMAC-SHA-256")}, Integrity: []ikereport.AlgorithmReport{ike("HMAC-SHA-1", 2, "HMAC-SHA-1")},
				SignatureHashes: []ikereport.AlgorithmReport{ike("SHA-256", 2, "SHA-256"), ike("SHA-1", 1, "SHA-1")}, CertificateRequested: true, CertificateAuthoritiesRequested: 2,
				ServerChoice: &ikereport.ServerChoiceReport{Encryption: "AES-CBC, 256-bit key", PRF: "HMAC-SHA-256", Integrity: "HMAC-SHA-1", KeyEstablishment: "ECP-384"},
				Features:     []string{"MOBIKE"}, Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"ike-refusing": func(r *netreport.Service) { r.IKE = &ikereport.Report{IKEv2Refused: true, IKEv1: "not detected"} },
		"ike-old": func(r *netreport.Service) {
			r.IKE = &ikereport.Report{IKEv1: "detected", IKEv1Detected: true}
		},
		"oracle": func(r *netreport.Service) {
			r.Oracle = &oraclereport.Report{ListenerDetected: true, ListenerReply: "refused", ListenerVersion: "19.0.0.0.0", Encryption: "not known", Primitives: oraclereport.NNEPrimitives,
				Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"pptp": func(r *netreport.Service) {
			r.PPTP = &pptpreport.Report{ServerDetected: true, ServerReply: "accepted", ProtocolVersion: "1.0", HostName: "pptp", Vendor: "Example", FirmwareRevision: "7",
				Security: "MS-CHAPv2 and RC4", Primitives: pptpreport.PPTPPrimitives, Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"smb": func(r *netreport.Service) {
			r.SMB = &smbreport.Report{ServerDetected: true, Versions: []settingreport.Algorithm{{Name: smbreport.Version311, Primitives: []string{"AES-GMAC", "AES-CMAC", "HMAC-SHA-256"}},
				{Name: smbreport.Version1, Primitives: []string{"MD5"}}}, Ciphers: []settingreport.Algorithm{smbreport.AES256GCM, smbreport.AES128CCM},
				Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"rdp": func(r *netreport.Service) { // it accepts TLS too
			r.StartTLS, r.TLS = "rdp", oldTLS()
			r.RDP = &rdpreport.Report{Ciphers: []settingreport.Algorithm{rdpreport.TripleDES, rdpreport.RC4With40, rdpreport.Unencrypted}, RSAKeyBits: 512, Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"rdp-open": func(r *netreport.Service) {
			r.StartTLS, r.RDP = "rdp", &rdpreport.Report{Ciphers: []settingreport.Algorithm{rdpreport.Unencrypted}}
		},
		"spice": func(r *netreport.Service) {
			r.SPICE = &spicereport.Report{ServerDetected: true, Version: "2.2", Channels: []spicereport.Channel{{Name: "Main"}, {Name: "Screen", Unencrypted: true}},
				Logins: []settingreport.Algorithm{spicereport.PasswordLogin(1024), {Name: spicereport.SASL, Primitives: []string{}}}, RSAKeyBits: 1024, Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"rustdesk": func(r *netreport.Service) {
			r.RustDesk = &rustdeskreport.Report{ServerDetected: true, Kind: rustdeskreport.KindComputer, Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"citrix": func(r *netreport.Service) {
			r.Citrix = &citrixreport.Report{ServerDetected: true, Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"rustdesk-server": func(r *netreport.Service) {
			r.RustDesk = &rustdeskreport.Report{ServerDetected: true, Kind: rustdeskreport.KindServer}
		},
		"ssh": func(r *netreport.Service) {
			r.SSH = &sshreport.Report{ServerBanner: "SSH-2.0-OpenSSH_10.2", KeyEstablishment: sshKex, HostKeyAlgorithms: sshHostAlgorithms, ExtensionMarkers: sshMarkers, Encryption: sshCiphers, MAC: sshMACs, Compression: sshNone,
				HostKeys: []sshreport.HostKeyReport{{KeyType: "ssh-rsa", Algorithm: "RSA", Bits: 1024, SHA256Fingerprint: "SHA256:aa", UsedFor: []string{"ssh-rsa"}, Certificate: &sshreport.CertificateReport{
					KeyID: "web", Serial: 9, ValidPrincipals: []string{"web.example"}, ValidAfter: "2026-01-01", ValidBefore: "2027-01-01", SigningKeyType: "ssh-ed25519", SigningKeyAlgorithm: "Ed25519", SigningKeyBits: 256, SigningKeySHA256: "SHA256:ca"}}},
				Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"ssh-bare": func(r *netreport.Service) { r.SSH = &sshreport.Report{ServerBanner: "odd banner"} },
		"vnc": func(r *netreport.Service) {
			r.VNC = &vncreport.Report{ProtocolVersion: "3.8", Offered: "list", SecurityTypes: []vncreport.TypeReport{vncreport.DescribeType(1), vncreport.DescribeType(2), vncreport.DescribeType(5), vncreport.DescribeType(19), vncreport.DescribeSubtype(260)},
				Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"vnc-mac": func(r *netreport.Service) {
			dh, rsa := vncreport.DescribeType(30), vncreport.DescribeType(33)
			dh.KeyBits, dh.Primitives = 4096, append([]string{"FFDH-4096"}, dh.Primitives...)
			rsa.KeyBits, rsa.Primitives = 2048, append([]string{"RSA-2048"}, rsa.Primitives...)
			r.VNC = &vncreport.Report{ProtocolVersion: vncreport.AppleVersion, Offered: "list", SecurityTypes: []vncreport.TypeReport{dh, rsa, vncreport.DescribeType(36), vncreport.DescribeType(35)},
				Notes: []string{vncreport.AppleSessionNote}, Problems: []string{}}
		},
		"vnc-tls": func(r *netreport.Service) {
			apple := vncreport.DescribeType(30)
			apple.KeyBits, apple.Primitives = 1024, append([]string{"FFDH-1024"}, apple.Primitives...)
			r.VNC = &vncreport.Report{ProtocolVersion: "3.8", Offered: "list", SecurityTypes: []vncreport.TypeReport{apple, vncreport.DescribeSubtype(258), vncreport.DescribeSubtype(261), vncreport.DescribeType(114)},
				Notes: []string{"A VNC note."}, Problems: []string{"A VNC problem."}}
			r.TLS = oldTLS()
			r.TLS.Notes, r.TLS.Problems = []string{"A TLS note."}, []string{"A TLS problem."}
		},
		"sqlserver": func(r *netreport.Service) {
			r.Protocol, r.StartTLS = "tls", netreport.StartTLSMSSQL
			r.TLS, r.MSSQLStrict = oldTLS(), oldTLS()
			r.MSSQLStrict.ProtocolVersions[0] = tlsreport.VersionReport{Version: "TLS 1.3", Supported: true, Primitives: []string{"TLS-1.3"}}
		},
	}
}

// protocolClients are clients of each protocol, as listening mode reports them.
func protocolClients() map[string]func(r *netreport.Client) {
	return map[string]func(r *netreport.Client){
		"ssh": func(r *netreport.Client) {
			r.SSH = &sshreport.ClientReport{ClientBanner: "SSH-2.0-OpenSSH_10.2", KeyEstablishment: sshKex, HostKeyAlgorithms: sshHostAlgorithms, ExtensionMarkers: sshMarkers, Encryption: sshCiphers, MAC: sshMACs, Compression: sshNone,
				Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"tls": func(r *netreport.Client) {
			r.TLS = &tlsreport.ClientReport{ServerNameRequested: "www.example", ALPNProtocols: []string{"h2"},
				ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true, Primitives: []string{"TLS-1.3"}}, {Version: "TLS 1.0", Supported: true, Primitives: []string{"TLS-1.0"}}},
				CipherSuites:     []tlsreport.CipherSuiteReport{{ID: "0x1302", Name: "TLS_AES_256_GCM_SHA384", Primitives: []string{"AES-256", "GCM"}}},
				Groups:           []tlsreport.GroupReport{{ID: "0x11EC", Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}, {ID: "0x001D", Name: "x25519", Primitives: []string{"X25519"}}},
				SignatureSchemes: []tlsreport.SchemeReport{{ID: "0x0905", Name: "mldsa65", Primitives: []string{"ML-DSA-65"}}, {ID: "0x0201", Name: "rsa_pkcs1_sha1", Primitives: []string{"RSA", "PKCS1-v1.5", "SHA-1"}}}, CertificateSignatureSchemes: []tlsreport.SchemeReport{{ID: "0x0401", Name: "rsa_pkcs1_sha256", Primitives: []string{"RSA", "PKCS1-v1.5", "SHA-256"}}},
				Signals: []string{"TLS_FALLBACK_SCSV"}, Extensions: []string{"server_name (0)", "unknown (30583)"}, Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"ike": func(r *netreport.Client) {
			sent := ikereport.DescribeKeyEstablishment(20)
			r.IKE = &ikereport.ClientReport{Version: "IKEv2", KeyEstablishmentSent: &sent, KeyEstablishmentBytes: 96, SignatureHashes: []ikereport.AlgorithmReport{ike("SHA-1", 1, "SHA-1")},
				Proposals: []ikereport.ClientProposal{{Number: 1, Encryption: []ikereport.AlgorithmReport{ike("AES-GCM, 256-bit key", 20, "AES-256", "GCM")}, PRF: []ikereport.AlgorithmReport{ike("HMAC-SHA-256", 5, "HMAC-SHA-256")},
					KeyEstablishment:                  []ikereport.AlgorithmReport{sent, ikereport.DescribeKeyEstablishment(2)},
					AdditionalKeyEstablishmentMethods: []ikereport.AdditionalKeyEstablishment{{Round: 1, Algorithms: []ikereport.AlgorithmReport{ikereport.DescribeKeyEstablishment(36)}, Optional: true}}},
					{Number: 2, Encryption: []ikereport.AlgorithmReport{ike("3DES", 3, "3DES", "CBC")}, PRF: []ikereport.AlgorithmReport{ike("HMAC-MD5", 1, "HMAC-MD5")}, Integrity: []ikereport.AlgorithmReport{ike("HMAC-MD5", 1, "HMAC-MD5")}, KeyEstablishment: []ikereport.AlgorithmReport{ikereport.DescribeKeyEstablishment(2)}}},
				Features: []string{"MOBIKE"}, VendorIDs: []string{"strongSwan"}, Notes: []string{"A note."}, Problems: []string{"A problem."}}
		},
		"ike-unread": func(r *netreport.Client) {
			r.IKE = &ikereport.ClientReport{Problems: []string{"the message is too short to be an IKE message"}}
		},
		"ike-old": func(r *netreport.Client) {
			r.IKE = &ikereport.ClientReport{Version: "IKEv1", IKEv1Transforms: []string{"3DES-CBC, SHA-1, pre-shared key, MODP-1024"}, IKEv1Mode: "aggressive"}
		},
	}
}

func TestFullProtocols(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	pol := policy.Default(list.All())
	// One file for each protocol: the text, then the CBOM's components and
	// the verdicts, which other programs read.
	write := func(name, text string, bom *cbom.BOM, verdicts any) {
		compareWithCopy(t, name+".txt", strings.Join([]string{text, "=== VERDICTS ===", indented(t, verdicts), "=== CBOM ===", indented(t, bom)}, "\n"))
	}
	for name, fill := range protocolServers() {
		report := emptyServer()
		report.ScanStarted = at
		fill(report)
		judge.Server(pol, report)
		write("server-"+name, serverText(t, report), cbom.Build(list.All(), report), report.Verdicts)
	}
	for name, fill := range protocolClients() {
		report := emptyClient()
		report.ConnectedAt = at
		fill(report)
		judge.Client(pol, report)
		write("client-"+name, clientText(t, report), cbom.BuildClient(list.All(), report), report.Verdicts)
	}
}
