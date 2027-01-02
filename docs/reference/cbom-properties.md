# CBOM property names

CycloneDX has no field for some of what Hordwise finds. Those facts are in the
CBOM as `properties`: a name that starts with `hordwise:`, and a value in plain
text. This page lists every name, for anyone who reads a CBOM with their own
tools. [The CBOM](cbom.md) explains the rest of the file.

## Contents

- [Reading them](#reading-them)
- [The file and its results](#the-file-and-its-results)
- [Servers and clients](#servers-and-clients)
- [TLS and SSH](#tls-and-ssh)
- [VPNs and other protocols](#vpns-and-other-protocols)
- [Machines](#machines)
- [Software on a machine](#software-on-a-machine)
- [Certificates and keys](#certificates-and-keys)
- [Next](#next)

## Reading them

A property looks like this:

```json
{ "name": "hordwise:starttls", "value": "smtp" }
```

- **A name can appear more than once** in a component, once for each value.
- **A name is left out** when there is nothing to say.
- **The value is for people.** Use the JSON report, described in
  [the results schema](results-file.md), if your program needs each part separately.

Leave out `hordwise:` when you look a name up below.

## The file and its results

| Name | What it holds |
| --- | --- |
| `results-file` | The results file that a CBOM of everything was made from. |
| `failed-target` | A server that could not be scanned, and why. |
| `saved-at` | When the result was saved. |
| `scanned-from` | The name of the computer that ran the scan. |
| `site` | The label given with `--site NAME`. |
| `services-linked-to-machines` | How many services were matched to a scanned machine, if there are any services. |
| `role` | What a component is: `client` or `machine`, or the part a Windows system file plays. |
| `note` | Something worth knowing. |
| `problem` | Something the scan could not do. |

## Servers and clients

| Name | What it holds |
| --- | --- |
| `ip-address` | The address scanned, or an address of the machine. |
| `protocol-detection` | How the protocol was found. |
| `starttls` | The protocol that TLS was started in, such as `smtp`. |
| `https-check` | What the web server said to one request. |
| `redirect-target` | The server that a redirect led to, if it was scanned too. |
| `quic-scan` | The HTTP/3 service that was scanned with the web server. |
| `runs-on` | The scanned machine that the server or client runs on, and how that was told. |
| `client-port` | The port a client connected from. |
| `listening-on` | The address where Hordwise listened for the client. |

## TLS and SSH

For a server the values are `yes` or `no`, and for a client `offered` or
`not offered`, for the first five.

| Name | What it holds |
| --- | --- |
| `extended-master-secret` | Whether session keys are tied to the whole handshake. |
| `secure-renegotiation` | Whether keys can be changed safely during a connection. |
| `encrypt-then-mac` | Whether data is encrypted before it is given a checksum. |
| `session-tickets` | Whether a client can resume a session with a ticket. |
| `ocsp-stapling` | Whether the server sends proof that its certificate is not revoked. |
| `compression` | TLS compression, which should be off. |
| `alpn-protocol` | A protocol the client asked for inside TLS, such as `h2`. |
| `server-name-requested` | The host name the client asked for. |
| `iana-id` | The registered number of an algorithm. |
| `primitives` | The basic algorithms that an algorithm is made of. |
| `server-banner` | The SSH server's first line, with its software. |
| `client-banner` | The SSH client's first line. |
| `ssh-feature` | An SSH protection that is not an algorithm, such as strict key exchange. |
| `ssh-compression` | A compression method offered. |
| `ssh-encryption-direction` | A cipher offered in one direction only. |
| `ssh-mac-direction` | A MAC (a checksum with a key) offered in one direction only. |

## VPNs and other protocols

| Name | What it holds |
| --- | --- |
| `server-choice` | The algorithms an IKE server chose. |
| `post-quantum-required` | Whether an IKE server refuses a connection without ML-KEM. |
| `post-quantum-chosen-when-offered-first` | Whether an IKE server chooses ML-KEM when it is offered first. |
| `certificate-requested` | Whether an IKE server asked for a certificate. |
| `ike-feature` | Something else that the IKE server or client supports. |
| `ikev1-transform` | A set of algorithms offered in the older IKEv1. |
| `key-establishment-sent` | The group an IKE client sent a key for. |
| `vendor-id` | How the IKE client's software names itself. |
| `ike-version` | The version in a VPN's settings. |
| `ike-proposals`, `esp-proposals` | The algorithms in a VPN's settings, for the key establishment and for the data. |
| `ike-proposals-set-in` | The file they are set in. |
| `encryption-level` | What Windows' VPN server asks of the traffic's encryption: `none`, `optional`, `required` or `maximum`. |
| `custom-policy` | The custom policy of Windows' VPN server: key establishment, encryption and integrity. |
| `wireguard-peers` | How many peers a WireGuard tunnel has. |
| `wireguard-peers-with-preshared-key` | How many of them also have a preshared key. |
| `smb-version` | A version of SMB that a file server accepts, or that the settings of Windows or Samba allow. |
| `rdp-cipher` | A cipher of Remote Desktop's own encryption that a server accepts, or that Windows' settings allow. |
| `radius-login` | A way to log in that a policy of Windows' RADIUS server accepts. |
| `spice-unencrypted` | A connection that a SPICE server accepts without TLS. |
| `spice-login` | A way to log in that a SPICE server offers without TLS. |
| `rustdesk-direct-access` | That a computer accepts RustDesk connections straight to its address, which are not encrypted. |
| `citrix-tls` | Whether a Citrix desktop uses TLS, and the port and versions that its settings and Windows' allow. |
| `vnc-security-type` | A way to log in that a VNC server offers. |
| `listener-reply`, `listener-error`, `listener-version` | An Oracle listener's answer, the error in it, and its version. |
| `server-reply` | A PPTP server's answer. |
| `vendor`, `host-name`, `firmware-revision` | What a PPTP server says about itself. |

## Machines

| Name | What it holds |
| --- | --- |
| `os`, `os-id`, `architecture` | The operating system and the kind of processor. |
| `machine-id` | An identifier of the machine, and where it came from. |
| `administrator` | Whether the scan ran as root or administrator, and could see everything. |
| `disk-search` | The folders searched, how long that took and what could not be read. |
| `package-manager` | What installs software there, such as `rpm`. |
| `fips-mode` | Whether the system allows only FIPS-approved cryptography; `none` on FreeBSD and macOS, which have no such mode. |
| `crypto-policy` | The system-wide cryptography policy (Red Hat family). |
| `container-crypto-policy` | The policy of an image or a container, and whether OpenSSL follows it there. |
| `crypto-policy-in` | On a component of such a policy, each image or container that it is for. |
| `openssl-config` | An OpenSSL configuration file, and what it changes. |
| `openssl-run-config` | One that running programs were told to use, and which programs. |
| `gnutls-config` | GnuTLS's own settings file, and its settings that matter. |
| `gnutls-container-config` | GnuTLS's settings file in an image or a container, and its settings that matter. |
| `gnutls-run-config` | A GnuTLS settings file that running programs were told to use, and which programs. |
| `node-run-option` | A running Node.js with an option that switches TLS 1.3 off, and the option. |
| `openssl-container-config` | An `openssl.cnf` in an image or a container, or a file it includes, that rules out post-quantum key establishment, and how. |
| `tls-setting` | A service's TLS setting, with its file and line. |
| `listening-port-not-checked` | A port in use that was not checked, and why. |
| `ssh-client-config`, `ssh-server-config` | An OpenSSH setting that matters. |
| `cng-algorithms` | The algorithms Windows offers to programs. |
| `cipher-suite` | A TLS cipher suite in Windows, and whether it is on. |
| `schannel-side` | Whether Windows' TLS settings are for the client or the server. |
| `dotnet-framework` | The .NET Framework's TLS settings. |
| `disk-unlock` | A way to unlock an encrypted disk. |
| `tpm` | The security chip. |
| `source` | The file, or the part of the system, that settings were read from. |

## Software on a machine

| Name | What it holds |
| --- | --- |
| `path`, `other-path` | Where it is, and where other copies are. |
| `archive` | The Java archive that holds a library. |
| `found-by` | How it was found. |
| `identified-by` | How a library inside an archive was recognised. |
| `package` | The package that installed it. |
| `openssl-provider` | A provider that is not OpenSSL's own and that its `openssl.cnf` switches on: its name and file, and the groups asked for. |
| `openssl-fips-only` | The FIPS provider that is all its `openssl.cnf` lets it use: its version and file. |
| `linked-by` | The programs that need the library: how many, and the first ten. |
| `capability` | Something it can do, such as ML-KEM key establishment. |
| `capabilities-note` | Why what a Java can do is not as its version suggests. |
| `check` | A setting that was checked, with the result. |
| `go-version`, `main-module` | For a Go program, the Go version and the name of its code. |
| `uses-crypto-tls` | Whether a Go program contains Go's TLS. |
| `uses-openssl` | Red Hat's or Microsoft's Go built the program to use OpenSSL. |
| `tls-fips-only` | The Go program was built with BoringCrypto and `crypto/tls/fipsonly`, which has no ML-KEM. |
| `requires-fips` | Microsoft's Go built the program always to run in FIPS mode. |
| `crypto-module` | The FIPS module in a Go program. |
| `default-godebug` | The Go settings built into the program. |
| `running-godebug` | The Go settings a running copy was given. |
| `running-golang-fips` | What `GOLANG_FIPS` does to a running copy: `on`, `off` or `not-set`. |
| `running-in` | The containers seen running the program. |
| `ssh-kex-algorithms` | The `KexAlgorithms` setting of an OpenSSH in an image or container, and the file it is in. |
| `ssh-ciphers`, `ssh-macs` | Its `Ciphers` and `MACs` settings in the same way, if they are set. |
| `running-godebug-unchecked` | Running copies whose settings could not be read. |
| `image-type` | Whether a Java is a full JDK or only runs programs. |
| `artifact` | The name a Java library is published under. |
| `security-provider` | A Java security provider, with its place in the order. |
| `settings-file` | A Java settings file that was read. |
| `running-setting` | A security setting a running Java was given. |
| `tls-disabled-algorithms`, `certpath-disabled-algorithms` | What that Java refuses in TLS and in certificates. |
| `follows-crypto-policy`, `crypto-policy-how` | Whether that Java follows the system's policy, and how. |
| `built-for`, `why` | The .NET Framework version a program was built for, and why that matters. |

## Certificates and keys

| Name | What it holds |
| --- | --- |
| `certificate-der-base64` | The whole certificate. |
| `certificate-source` | Where a root came from, if the server did not send it. |
| `issued-by` | The certificate that issued this one. |
| `certificate-authority-key` | The key of the authority that signed an SSH host certificate. |
| `machine-certificate` | A certificate the machine's services use, and where it is. |
| `certificate-file`, `key-file` | A certificate or private key in a file. |
| `private-key-held-in`, `private-key-provider` | For a private key that Windows holds: where it is, such as `software key store` or `TPM`, and the name of the key storage provider. |
| `store-certificate` | A certificate in another Windows store. |
| `trust-store` | A list of trusted authorities. |
| `container-trust-store` | The list in images or a container. |
| `trusted-root` | An authority in such a list. |
| `refused-cas` | How many authorities a list refuses on purpose. |
| `software-signing-key` | A key trusted to sign packages. |
| `image-signing-key` | A key trusted to sign container images: what it signs, its file and the registries it is for. |
| `image-signing-policy` | A `policy.json` in force, and what it does with images that need no signature. |
| `kernel-key` | A key the Linux kernel trusts. |
| `kernel-module-signing` | Whether the kernel insists on signed modules. |
| `secure-boot`, `secure-boot-key` | Whether Secure Boot is on, and what it trusts. |
| `ssh-authorized-keys` | How many SSH keys can log in, for how many users. |
| `ssh-weak-authorized-keys` | A weak key among them. |
| `ssh-unread-authorized-keys` | A line among them that Hordwise could not read as a key. |
| `ssh-authorized-authority` | An authority trusted to let SSH users in. |

## Next

- [The reference pages](README.md): every other option, protocol and file.
- [The CBOM](cbom.md): what else is in the file, and how to make one.
- [The results schema](results-file.md): the same facts, as separate fields.
