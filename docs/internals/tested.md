# What has been tested

This page lists the real products Hordwise has been tried against, and what each test showed.
Read it when you want to know how far to trust a result for a particular product. If you try one that is not here, a report of the result is always welcome. For the short list of what is supported, see
[Supported protocols](../reference/protocols.md).

*Same comparison* means that every cipher suite and TLS 1.3 group in the report
was compared with `openssl s_client`, as under
[IMAP and POP3](#mail-chat-and-news).

## Contents

- [Web and TLS servers](#web-and-tls-servers)
- [SSH](#ssh)
- [Mail, chat and news](#mail-chat-and-news)
- [Files, directories and databases](#files-directories-and-databases)
- [Windows, remote desktop and VPNs](#windows-remote-desktop-and-vpns)
- [QUIC and DTLS](#quic-and-dtls)
- [Listening mode](#listening-mode)
- [Other checks](#other-checks)
- [Next](#next)

## Web and TLS servers

### TLS

This server speaks TLS from the first byte.

- OpenSSL test server.

### Other TLS stacks and unusual settings

These are TLS servers on other stacks, and servers set up to behave oddly. On 2026-12-17 each scan was compared with `openssl s_client` 3.5 and GnuTLS 3.8.10, for the TLS versions and TLS 1.3 groups.

- nginx 1.18 (OpenSSL 1.1.1) and the current Alpine build, Caddy 2 (Go), HAProxy, Redis 8, Mosquitto 2, PostgreSQL 17, Node, Python and Java 11, 21, 25 and 27 (JSSE): all agreed.
- Set up oddly, all agreed: TLS 1.3 only; TLS 1.2 with one curve; groups limited to X25519 and P-384; TLS 1.0 and 1.1 switched on (nginx 1.18 with `@SECLEVEL=0`); a client certificate required; an HTTP/2-only ALPN list.
- A server that refuses clients sending no name (`ssl_reject_handshake`): scanned by IP address it was wrongly called plain HTTP (fixed: the report now says it needs a name), and with `--sni NAME` it agreed.
- Exim 4.100 on AlmaLinux and FreeBSD, greeting 10 to 17 seconds late: found no TLS before the fix, agreed after it (scans of 20 to 50 seconds). On 2027-01-01, one that greeted late only now and then, as its look-ups were remembered for a while, was scanned in full with the usual timeout.
- NATS (plain-text `INFO` first, then TLS) is not a protocol Hordwise knows: the scan stops with an error naming the greeting.

### Servers that insist on a site name

Each was given one site, `right.test`, and scanned by address, with a wrong name and with
the right one (2026-12-25).

| Server | By address | Wrong name |
| --- | --- | --- |
| nginx with `ssl_reject_handshake`, HAProxy with `strict-sni` | Refused; the report asks for `--sni`. | The same |
| Caddy | Key establishment read, the rest unknown; the report asks for `--sni`. | The same |
| Caddy with `default_sni` | Not tried. | Scanned without the name |
| Java 25 (JSSE) with an `SNIMatcher` | Scanned in full. | Scanned without the name |

With the right name, each was scanned in full (Caddy with `default_sni` was not tried).

### ML-DSA certificates

This was a TLS 1.3 server with an ML-DSA-65 certificate (nginx, OpenSSL 3.5.10, Debian 13).

- Go's own client fails with "handshake failure" (it does not offer ML-DSA in `signature_algorithms_cert`). Hordwise's own small TLS 1.3 client reads the certificate chain; it matched `openssl s_client`.
- The server's signature is not verified.
- Servers with two certificates (`openssl s_server`, OpenSSL 3.5.10, 2026-12-28): both were read for RSA with ML-DSA-65, RSA with ECDSA P-256, RSA with RSA-PSS, and ML-DSA-65 with Ed448, over TLS 1.3 alone, and for RSA with ML-DSA-65 over TLS 1.2 and 1.3.

### Post-quantum key establishment only

These were TLS 1.3 servers that accept none of the usual elliptic curve groups (`openssl s_server`, OpenSSL 3.5, 2026-12-22).

- X25519MLKEM768 alone, with an ML-DSA-65 certificate: reported as *PQ only*. Before, Hordwise found no TLS at all.
- ML-DSA-87 certificate with only MLKEM1024, SecP384r1MLKEM1024, SecP256r1MLKEM768, MLKEM768 or P-384 (OpenSSL 3.5.10, 2026-12-23): the certificate is read with each. Before, it was missing from all five reports.
- Ed448 certificate with only P-256 (the same OpenSSL and day): the certificate is read, and its key and signature are named.
- brainpoolP256r1 alone: reported as *No PQ*. Its signature schemes cannot be tested.

### Erlang's own TLS

These were servers that use the TLS library of Erlang/OTP, from the official images and others, compared with `openssl s_client` 3.5 (2026-12-24).

- Erlang 29 with OpenSSL 3.5: *PQ with fallback* (X25519MLKEM768).
- Erlang 28.3 and 28.4 with OpenSSL 3.5: *Classical preferred*. Before, Hordwise said *No PQ*, because these releases refuse a client that lists a post-quantum group without sending a key for it.
- The newest Erlang 28, and CouchDB, which runs on one: *Classical preferred*.
- Erlang 28.3 and 29.0 with OpenSSL 3.0: *No PQ*. Erlang leaves out what its OpenSSL does not have.
- ejabberd uses OpenSSL's TLS and not Erlang's: *PQ with fallback*.

### TLS 1.2 curves with an ECDSA certificate

These tests looked at the TLS 1.2 curves of a server with an ECDSA P-256 certificate (`openssl s_server`, OpenSSL 3.5.10).

- Fixed 2026-12-10: the scan listed x25519, x448 and P-256 and missed P-384 and P-521, which the server accepts, because it removed each curve found from the next offer, including P-256, which OpenSSL needs to check its own certificate.
- The certificate's curve now stays in every offer, last.
- The list now matches `openssl s_client -groups <curve>:P-256` for each curve.
- A server that prefers its certificate's curve and ranks the others below it still hides them (the scan stops when it picks that curve again)

### A printer

A printer was scanned for HTTPS and IPP printing (ports 443 and 631, which are ordinary TLS).

- HP OfficeJet Pro 6970: TLS 1.0 to 1.2, RSA key establishment only (no forward secrecy), 3DES still accepted, 2048-bit self-signed certificate.
- The cipher suites matched `openssl s_client`, and 3DES (not in openssl) was confirmed with a separate Go client.
- Ports 80 and 8080 are plain HTTP and reported as such.
- No IKE service.
- The raw printing ports (515, 9100) were deliberately not scanned: a printer may print whatever arrives there.

The printing system CUPS 2.4.21 with GnuTLS 3.8.14 (Fedora 45, 2026-12-24) is *PQ with fallback* as it comes, and *No PQ* with `SSLOptions NoSystem` or `MaxTLS1.2`.

### A key manager

A Thales CipherTrust Manager virtual machine was scanned as it was found, on 2026-12-24. Its version was not known.

- The web page (443), KMIP (5696) and Thales' own NAE protocol (9000): TLS 1.2 and 1.3, 4096-bit RSA certificates, and no post-quantum key establishment. The same comparison agreed on all three.
- The web page accepts ten classical groups, X448 and finite-field ones among them. The other two accept X25519, P-256, P-384 and P-521.
- SSH (OpenSSH 10.4) is *PQ with fallback*, with `mlkem768x25519-sha256`. The lists matched those that OpenSSH's own client showed.

Thales' release announcements say that version 2.24 adds ML-KEM to KMIP and NAE, and that 2.21 has a preview of it for the web page. Neither has been tried.

### Names with several addresses, over UDP

Caddy (HTTP/3) and a FortiGate (IKEv2) were each found and scanned under a name whose first
address does not answer (2026-12-25).

### Secure time (NTS)

NTS (secure time) does its key establishment on port 4460, which is ordinary TLS.

- chrony 4.6.1 (Debian 13): TLS 1.3 only, no post-quantum groups.

### SNMP over TLS

SNMP over TLS uses ports 10161 and 10162, and is scanned as ordinary TLS.

- Net-SNMP 5.9.4 (Debian 13).
- With default settings it refuses every handshake, from `openssl s_client` too.
- Allowed to (`tlsAlgorithms DEFAULT:@SECLEVEL=0`), it offered TLS 1.0 only, matching openssl.

### Syslog and RELP over TLS

Syslog over TLS uses port 6514, and RELP over TLS has no standard port. Both are scanned as ordinary TLS.

- rsyslog 8.2504.0 (Debian 13 packages), `imtcp` with the GnuTLS driver and no client certificates (`anon`), and `imrelp`.
- The `imtcp` input offered TLS 1.0 to 1.2 but not 1.3, and accepted anonymous cipher suites (checked with `openssl s_client`); RELP offered TLS 1.3.
- Neither offered post-quantum groups.
- The scan of port 6514 left nothing in the log.
- On an odd port, with `--redirect-check on` (before 2026-12-10 the default), the redirect check's `GET /` request was recorded as six log messages.
- Retried 2026-12-10 with the new default (`imtcp` on 6514 and 7514, RELP on 2514): nothing was logged by scans of 6514 (skipped silently), of 7514 or 2514 by default (the report says the request was not made), or with `--redirect-check off`; `--redirect-check on` on 7514 logged one `GET /` line.
- Inputs that require client certificates have not been tried.

## SSH

### OpenSSH

These SSH servers were scanned.

- OpenSSH 10.0.
- Ciphers, MACs and compression (read from the same KEXINIT message as the key establishment, with no extra connections) checked on OpenSSH 10.0p2 (Debian 13), 2026-12-12.
- OpenSSH 10.6p2 (Alpine), 2026-12-25: a post-quantum host key (`ssh-mldsa44-ed25519`), a certificate for it, and certificates signed by a post-quantum authority. All were fetched and judged, with the fingerprints that `ssh-keygen` shows.
- Microsoft's OpenSSH for Windows: 9.5 (built into Server 2025 and the Server 2028 preview) offers no post-quantum key establishment; the 10.4 preview from Win32-OpenSSH, with default settings, offers mlkem768x25519-sha256 first and both sntrup761 names.
- The size of the group in `diffie-hellman-group-exchange-sha256` (2027-01-01): 2048 bits on OpenSSH 9.9 (AlmaLinux 10) and 9.5 (Windows Server). AlmaLinux gave 4096 or 8192 bits to a request that allowed more. FreeBSD 15.1 (10.0) and macOS 26 (10.5) do not offer the method.
- The report matched `ssh -vv`

### Dropbear

- 2020.81 (Ubuntu 22.04) and 2022.83 (Debian 12), 2026-12-26: no post-quantum key establishment.
- 2026.95 (Alpine and Debian sid), 2026-12-26: both sntrup761 names, then mlkem768x25519-sha256, before the classical ones. Its client, `dbclient`, was read in listening mode.

## Mail, chat and news

### SMTP STARTTLS

- Exim, port 25.

### IMAP and POP3 STARTTLS

- Dovecot 2.4.1, default settings: offered X25519MLKEM768.
- All checked on Debian 13 (OpenSSL 3.5.10), with every cipher suite and TLS 1.3 group the report listed compared with `openssl s_client` trying each one: they matched exactly.

### LMTP STARTTLS

- Dovecot 2.4.1 (Debian 13), port 24: same comparison.
- Dovecot is recognised by port 24, as its greeting does not say LMTP.

### ManageSieve STARTTLS

- Dovecot Pigeonhole 2.4.1 (Debian 13), port 4190: same comparison, identical to the other services on that machine.

### NNTP STARTTLS

- INN 2.7.4's `innd` (Debian sid, 2026-12-26), which hands readers to `nnrpd`: STARTTLS on port 119 and `nnrpd -S` on 563 both scanned in full. Its greeting waits for a look-up of the scanning machine's name, and a slow DNS server can cost results.
- INN 2.7.3 (Debian 13), `nnrpd` reader daemon: every TLS 1.3 group matched `openssl s_client -starttls nntp` tried one group at a time (X25519MLKEM768, x25519, x448, P-256/384/521, ffdhe2048 and 3072).
- INN's main daemon on port 119 (`innd`, the feed server) does not offer STARTTLS; only `nnrpd` does. Run it on its own port or scan a reader service.
- `nnrpd` waited 10 to 16 seconds to greet when it could not look up the client's name.

### IRC STARTTLS

- InspIRCd 3.18.0 (Docker image, GnuTLS), `starttls` module: TLS 1.0 to 1.3 and the groups listed; versions and the P-256 and P-384 groups were confirmed with a separate client.
- `openssl s_client -starttls irc` does not work with this server, and `x25519` and `x448` were not confirmed independently.
- InspIRCd 4 (Debian 13) has no STARTTLS.
- UnrealIRCd 6 (built from source, 2026-12-26): its TLS port 6697 was scanned in full (X25519MLKEM768 and classical groups). STARTTLS on 6667 works, but the server turns an address away after about two unfinished handshakes. The scan then stops early and says so.

### XMPP clients

This is the STARTTLS that XMPP clients use.

- Prosody 13.0.1.
- Prosody 13.0.8 with OpenSSL 3.5 (FreeBSD, 2026-12-24): *No PQ* as it comes, and *PQ with fallback* once `curveslist` names X25519MLKEM768. On AlmaLinux 10 in FIPS mode it accepts no TLS until `curveslist` names only what FIPS allows; with SecP256r1MLKEM768 and P-256 it is *PQ with fallback*.
- Same comparison.
- Scanning by IP address needs `--sni DOMAIN`, with the XMPP domain.
- ejabberd 26.12 (its Docker image, 2026-12-24), found by `host --probe-services`, which took its domain from its settings: ports 5222, 5223 and 5269 all answered.
- The same ejabberd with `no_tlsv1_3` in `c2s_protocol_options`: *No PQ* on its client ports, and still *PQ with fallback* on 5269.

### XMPP server to server

This is the STARTTLS between XMPP servers (`xmpp-server`, port 5269).

- Prosody 13.0.1 (Debian 13): TLS 1.2 and 1.3 with the same groups as its client port; versions matched `openssl s_client -starttls xmpp-server`.
- It accepted the stream with a made-up sender name (`hordwise.invalid`).
- Other servers may insist on a real one.

## Files, directories and databases

### FTP

FTP starts TLS with the `AUTH TLS` command.

- vsftpd 3.0.5: one TLS 1.2 cipher suite and only the P-256 group, and no post-quantum key establishment.
- Same comparison.
- ProFTPD 1.3.9f on AlmaLinux 10 with a welcome message (`DisplayConnect`), on an unusual port (2026-12-23): found by itself, with X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. The lines of its welcome message have no reply code in front, which FTP allows and mail does not.
- The FTP service of IIS on Windows Server 2022 and the 2028 preview (2026-12-31), with `AUTH TLS` on port 21 and TLS from the start on port 990: both were found automatically. On both systems it accepted TLS 1.2 but not TLS 1.3, which means *No PQ*, even where WinRM on the same machine offered ML-KEM. OpenSSL agreed on the TLS versions, and on every TLS 1.2 cipher suite it could test (it had no 3DES, which Server 2022 also accepted).
- A machine scan of the 2028 preview listed the certificate of an IIS FTP site, with each of the three ports the site listened on.

### LDAP

LDAP starts TLS with its StartTLS operation.

- OpenLDAP 2.6.10: offered X25519MLKEM768.
- Same comparison.
- Also an Active Directory domain controller: StartTLS (ports 389, 3268), LDAPS (636) and Global Catalog (3269) offered TLS 1.0 to 1.3 with X25519MLKEM768, and its certificate chain (RSA server key, ML-DSA-65 issuing CA) was read; versions, TLS 1.2 cipher suites, TLS 1.3 groups and chain matched `openssl s_client`
- Samba 4.25.3 as a domain controller, with GnuTLS 3.8.14 (Fedora 45, 2026-12-24), LDAPS: *No PQ* as it comes, and *PQ with fallback* with `+GROUP-X25519-MLKEM768` added to `tls priority`.

### PostgreSQL

- PostgreSQL 17.12, default settings: only the P-256 group, and no post-quantum key establishment.
- Same comparison.

### MySQL and MariaDB

Both are scanned with `--protocol mysql`.

- MariaDB 11.4 (official Docker image), port 3306: detected from its greeting, 67 connections per scan.
- Also tested with host blocking turned on: with the default limit of 100 one scan completes and a second is blocked (error 1129), and the scan then stops cleanly.
- MySQL 8.4.13 and 26.7.0 (official Docker images, 2026-12-24), port 3306, checked against `openssl s_client`: the same versions and groups. 8.4 has *No PQ*, as its groups are P-256, P-384 and P-521 only. 26.7 has *PQ with fallback*, with X25519MLKEM768 and four more post-quantum groups.
- The same two after `SET PERSIST` had limited them to TLS 1.2, and 26.7 to X25519: *No PQ* for both. `hordwise host` named the saved settings as the cause.

### SQL Server

SQL Server is scanned with `--protocol mssql`, and port 1433 is detected automatically. Both ways of starting TLS are scanned: TDS 7.x (TLS wrapped inside TDS packets, report field `tls`) and strict TDS 8.0 (TLS from the first byte, report field `mssql_strict`).

- SQL Server 2022 (16.0.4315, official Linux Docker image), port 1433.
- The TDS 7.x results were checked against an independent handshake with Python's TLS library through a separately written TDS wrapper: same versions and same preferred cipher suite.
- The cipher suites found match the server's configured list.
- The scan left nothing in SQL Server's error log apart from its refusal of strict mode.
- SQL Server 2022 on Linux refuses strict mode (error 17821, "A valid TLS certificate is not configured to accept strict connections") even with a CA-signed certificate for its host name. The report keeps only TDS 7.x.
- SQL Server 2025 (official Linux Docker image, port 1433, with a CA-signed certificate): both modes found.
- Strict mode was checked against `openssl s_client`: same TLS 1.3 cipher and signature type, with or without the `tds/8.0` ALPN name.
- SQL Server 2025 on Windows (17.0.1000.7, no updates, on the Server 2028 preview, with Windows' own TLS): as installed, TDS 7.x only, TLS 1.2, no post-quantum key establishment.
- With a certificate naming the server, strict mode was found too, with TLS 1.3 and all three ML-KEM groups (all turned on in Windows beforehand).
- With forced strict encryption the report says strict only.
- After Cumulative Update 11 (17.0.5065.9) both modes gave the same versions and groups: TDS 7.x still stopped at TLS 1.2.
- SQL Server 2022 on Windows has not been tried.

### Oracle Database with TLS

Oracle calls this TCPS. It is TLS from the first byte. Port 2484 is labelled automatically, and 1522 is not.

- Oracle AI Database 26ai Free (23.26.4, official Docker image `container-registry.oracle.com/database/free`), TCPS on port 2484 with a self-signed wallet certificate and client certificates requested (the default).
- Results checked against `openssl s_client`: same versions, preferred TLS 1.3 group (X25519MLKEM768: Oracle 26ai offers post-quantum hybrid key establishment out of the box), cipher suites and signature type.
- The certificate is still collected when the listener allows TLS 1.3 only (`SSL_VERSION = 1.3`, which must go in `listener.ora`; the listener ignores it in `sqlnet.ora`).
- Oracle's own Native Network Encryption on port 1521 is not TLS and is not scanned in full.

### Oracle Net without TLS

Oracle Net without TLS is detected automatically on port 1521, or scanned with `--protocol oracle`. Hordwise only detects it: it sends one TNS CONNECT for a made-up service; the report says connections use Native Network Encryption (unauthenticated classic Diffie-Hellman) or none, classified through the primitive `Oracle-NNE`.

- The same Oracle AI Database 26ai Free container, port 1521: the listener refused with error 12514 (unknown service), as expected, and logged one refused connection naming the program `hordwise`.
- It hides its version (`VSNNUM=0`).
- A listener that sends its version, and one that asks for the request again (RESEND), are only tested with a stand-in.
- Whether a server uses NNE or no encryption is not determined.

## Windows, remote desktop and VPNs

### RDP

- a remote desktop service, port 3389.
- Windows Server 2016, 2019, 2022, 2025 and the 2028 preview refused Remote Desktop's own encryption as they were set (2027-01-02).
- Windows Server 2022 and the 2028 preview: 24 combinations of security layer, encryption level and NLA each. The network scan and the machine scan agreed on the three that both were run on.
- xrdp on Ubuntu 26.04: five combinations of `security_layer` and `crypt_level`, each reported as it was set.
- GNOME Remote Desktop 50.2 on Ubuntu 26.04 (2027-01-02), which uses the FreeRDP library: TLS 1.2 and 1.3 with X25519MLKEM768, and no encryption from before TLS. OpenSSL agreed on the versions and the group. It left about one connection in ten unanswered when they followed each other closely. Hordwise now asks again, and the report has no gaps.
- FreeRDP 3.33.1's own server (`freerdp-shadow-cli`): the same TLS, but as installed it also accepted the older encryption without TLS, with RC4 and Triple DES. KDE's server (krdp) uses the same library, and was not run.

### RD Gateway

- Windows Server 2022: HTTPS on port 443, and DTLS on UDP port 3391. The machine scan named both.

### SPICE

- QEMU 10.2.1 with libspice-server 0.16.0 on Ubuntu 26.04 (2027-01-02): without TLS, with TLS for some connections, with TLS for all, and with SASL. Each was reported as it was set.
- Its TLS offered TLS 1.2 and 1.3 with X25519MLKEM768, also with the options that Proxmox starts QEMU with.
- A Proxmox host on Debian 13 (2027-01-02), with `hordwise host --probe-services` on the host itself: the SPICE ports of all 28 virtual machines, 61000 to 61027, were found and named. Each accepted TLS 1.2 and 1.3 with X25519MLKEM768.
- The same host's web page on port 8006 accepted the same versions and group. It was tied to the certificate that the administrator had added. Proxmox Backup Server was not tried.

### RustDesk

- RustDesk 1.5.5 on Ubuntu 26.04 (2027-01-02), with direct IP access on: recognised on its usual port. Its first message was not encrypted, and RustDesk's source shows that nothing after it is either.
- RustDesk server 1.1.16: recognised on ports 21115 and 21116. Ports 21117 to 21119 said nothing that names them. The machine scan found the server's key and the program's.
- RustDesk on Windows and macOS, and the server on FreeBSD, were not run: where their files are is from RustDesk's source and FreeBSD's package. On Windows Server 2022, sample settings in both places were found and read.

### Citrix NetScaler

- NetScaler CPX 14.1-73.30 in Docker (2027-01-02), with TLS and DTLS services: as they come, with TLS 1.3 with and without X25519MLKEM768, with an ECDSA certificate, and with DTLS 1.0 and 1.2. The versions, cipher suites and groups that Hordwise reported matched NetScaler's settings and OpenSSL's client. NetScaler refused X25519 in TLS 1.2, although its settings list it.
- As they come, the TLS services accept SSL 3.0 and TLS 1.0 to 1.2, but not TLS 1.3. Hordwise reported each one.
- NetScaler Gateway itself, which needs a licence of its own, was not tried.

### Citrix desktops

**Not tried on a real one** (2027-01-02), as Citrix's software was not to be had.

- The network scan recognised a stand-in that sends the greeting in nmap's list of services.
- The machine scan read the settings from Citrix's documentation, put by hand on Windows Server 2022: TLS off, as it comes, and with the cipher suite sets COM and GOV. It tied the certificate to Citrix, and left out SSL 3.0, which Citrix's settings allowed and Windows' refused.

### SSL 3.0

- OpenSSL 1.0.1t `s_server` on Debian 7 (2027-01-02), with SSL 3.0 beside TLS 1.0 to 1.2, with SSL 3.0 turned off, and with SSL 3.0 alone: each was reported correctly. With SSL 3.0 alone, the report has the certificate too.
- Citrix NetScaler as it comes accepts it.
- Remote Desktop on Windows Server 2016, 2019 and 2022, and LDAP over TLS on a Windows domain controller, refused it.

### AnyDesk

- AnyDesk 8.1.1 on Ubuntu 26.04 (2027-01-02), without internet access: port 7070 accepted TLS 1.2 and 1.3, with no post-quantum group. The network scan named it, and the machine scan found its certificate and key, and checked its port.
- AnyDesk on Windows and macOS was not run, and nor was a session between two computers.

### NoMachine

- NoMachine Enterprise Desktop 10.3.10 on Ubuntu 26.04 (2027-01-02): port 4000 accepted only TLS 1.2, with P-256 and `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, though the program comes with OpenSSL 3.5.10. It refused RC4, whichever version the greeting gave. The web pages on port 4443 accepted X25519MLKEM768.
- The machine scan checked both ports, and found the certificate and key of each.
- Listening mode recognised NoMachine's own client, which offered the same one curve and one cipher suite.
- No desktop session was made, and NoMachine on Windows and macOS was not run.

### Windows Server

Windows Server 2028 preview (build 29706) was scanned for RDP, IIS, HTTP/3 and SMB over QUIC.

- By default RDP and IIS offered TLS 1.2 and 1.3 with X25519MLKEM768; with Windows' other two ML-KEM groups turned on, all three were reported on RDP, HTTPS and QUIC.
- IIS and SMB over QUIC share UDP port 443, and both were reported.

WinRM over HTTPS (port 5986) was scanned on Windows Server 2022 (build 20348.2227) and the 2028 preview on 2026-12-31, and was found automatically on both. A real WinRM request confirmed the service.

- Server 2028 preview: *PQ with fallback*, with TLS 1.2 and 1.3 and all three ML-KEM groups.
- Server 2022: *No PQ*, with TLS 1.0 to 1.3 accepted.
- OpenSSL agreed on the TLS versions, on X25519MLKEM768, and on every TLS 1.2 cipher suite it could test (it had no 3DES, which Server 2022 also accepted).
- A machine scan of Server 2022 named WinRM as the service that uses the certificate.

### Windows VPN server

The Windows VPN server (RRAS) on the same machine was scanned for IKEv2, IKEv1 and PPTP.

- By default: IKEv2 with 1024-bit Diffie-Hellman only (3DES and SHA-1 among the choices), IKEv1 accepted, PPTP answering, no post-quantum key establishment.
- With a custom policy (P-384, AES-GCM-256, SHA-384) the IKEv2 report matched it.
- With two more custom policies (2026-12-31), the IKEv2 report matched each: 2048-bit Diffie-Hellman with AES-CBC-256 and SHA-256, and P-256 with AES-GCM-128 and SHA-384.
- SSTP (2026-12-31), with IIS stopped, and the server confirmed by a real SSTP request: *PQ with fallback*, as it uses Windows' own TLS.
- PPTP (2026-12-31): reported when its ports were turned on.
- IKEv1 was accepted whether L2TP was turned on or off, and with each custom policy. A separate check, which did not use Hordwise, agreed.

On 2027-01-02 its settings were changed on the Server 2028 preview (build 29706), and compared with what it then accepted:

- IKEv2 accepted 1024-bit Diffie-Hellman only, at all four encryption levels. The highest, maximum, left AES-256 as the only cipher.
- L2TP's default policy accepted P-384 and 1024-bit Diffie-Hellman, both with SHA-1. This check did not use Hordwise, which lists no IKEv1 algorithms.
- With a custom L2TP policy (2048-bit Diffie-Hellman, AES-256, SHA-256) it accepted exactly that.
- Machine scans listed the right types as on, and the right policy: Windows' default, and a custom one (P-384, AES-GCM-256, SHA-384).
- PPTP answered on port 1723 even when it was off, after the machine was restarted too. It accepted a call only when it was on.

The Windows VPN server on Windows Server 2022 (build 20348.2227) was scanned for IKEv2, IKEv1, PPTP and SSTP on 2026-12-31.

- By default: the same IKEv2 answers as the Server 2028 preview, IKEv1 accepted, and PPTP answering.
- With two custom policies (2048-bit Diffie-Hellman with AES-CBC-256 and SHA-256, and P-384 with AES-GCM-256 and SHA-384) the IKEv2 report matched each.
- IKEv1 was still accepted with L2TP turned off.
- PPTP (2027-01-02): with it turned off, port 1723 still answered, after a restart of the service and of the machine. It accepted a call only when PPTP was on.
- A VPN service that hung and was stopped by force left port 1723 closed until the machine was restarted, even with PPTP on (seen on the Server 2028 preview).
- SSTP, with IIS stopped, and the server confirmed by a real SSTP request: *No PQ*, with TLS 1.0 to 1.3 accepted. OpenSSL agreed on the TLS versions and on the TLS 1.3 groups it was asked about.
- A machine scan listed the certificate of the SSTP service, and said that the machine may be a VPN server.

### VNC

VNC is scanned with `--protocol vnc`.

- TigerVNC 1.15.0 with certificate TLS, anonymous TLS, password and RSA-AES types: the list matched its settings; the TLS handshake chose X25519, no ML-KEM; it refused the address after repeated scans, as expected.
- x11vnc 0.9.17 with `-ssl -vencrypt`: types listed, ML-KEM chosen.
- x11vnc on FreeBSD 15.1 with certificate TLS only (2026-12-23), where the second handshake decides the answer: *PQ with fallback* with OpenSSL's own list, *PQ only* with ML-KEM as its only group, and *Classical preferred* with X25519 first.
- TigerVNC 1.16.2 on FreeBSD 15.1 (2026-12-23), whose GnuTLS has no ML-KEM: *No PQ*, and not blocked after three scans in a row.
- x11vnc without TLS did not answer in the test container, even to a bare connection, and is untested.
- On Windows: TightVNC 2.8.91 (VNC password and Tight, both unencrypted) and UltraVNC 1.8.3.2 without its encryption plugin (UltraVNC's own type and VNC password, both unencrypted).
- TightVNC 4.1.0 with the free licence accepted no connections.
- TigerVNC 1.16.2 with GnuTLS 3.8.14 (Fedora 45, 2026-12-22), certificate TLS with X25519MLKEM768: *PQ with fallback* beside RSA-AES, and *Encryption optional* beside a password only or no login.
- macOS 26.7.3 Screen Sharing (2027-01-02): Apple's Diffie-Hellman (4096 bits), RSA (2048 bits), SRP and Kerberos logins, as the Mac listed them. Its two logins that ask the Mac's user for permission were not switched on, and older versions of macOS were not tried.
- `hordwise host --probe-services` (2027-01-02): on FreeBSD 15.1, TigerVNC 1.16.2 and x11vnc with a password, with certificate TLS and with no login were each found, and agreed with their settings. TigerVNC refused the scans that followed soon after, and the report said so. On macOS 26.7.3, Screen Sharing was found with the same logins as over the network.
- RealVNC and UltraVNC's encryption plugin have not been tried (RSA-AES with other servers is tested only with a stand-in)

### IKEv2 and IPsec

IPsec VPNs agree their keys with IKEv2, on UDP ports 500 and 4500.

- strongSwan 6.0.1 (Debian 13) and 6.1.0 (Alpine, for ML-KEM), each given a known list of algorithms.
- The key establishment groups, ciphers, PRFs, integrity algorithms and ML-KEM sizes reported matched the lists, including servers that allow some algorithms with some groups only, and servers that require ML-KEM.
- IKEv1 was reported only when strongSwan accepted it.
- strongSwan 6.2.0 with packets lost at random in both directions (2026-12-25): no wrong key establishment verdict, and every incomplete report says so. With 5% or 10% lost, 46 scans in 47 were complete, and took 9 to 22 seconds (32 to 59 before lost offers were sent again sooner). With 20% lost, one in six was, in just over a minute.
- That strongSwan was built without IKEv1 (its log says so), and was reported as *not detected*.
- Windows Server 2025's own IKE service, answering through a temporary IPsec rule: the groups, ciphers, PRFs and integrity algorithms matched its built-in default set (3DES, SHA-1 and 1024-bit DH among them) and a custom default set.
- Windows accepts any post-quantum part of an offer, even a made-up one; Hordwise detects this and counts none.
- strongSwan 6.0.6 (AlmaLinux 10, 2026-12-13) with its default proposal: 41 ciphers found, Camellia-CCM included, each key length listed 256, 192, 128 as offered; its own choice AES-CBC 128, HMAC-SHA2-256, P-256.
- In FIPS mode it agrees to Curve25519 but cannot make an X25519 key, and refuses a genuine offer with it: Hordwise then makes the offer with the next group and says so in a note (before, the server's choice went undetermined).
- Whether ML-KEM is required (2026-12-16, strongSwan 6.0.6 in FIPS mode): reported as required when every proposal has it (ML-KEM-768 with ECP-384), also with IKEv1 allowed beside it, and as optional with `ke1_none` or a second, classical proposal.
- ML-KEM as the first exchange: 768 and 1024 alone were reported as required, and 768 in one proposal with ECP-384 as optional.
- ML-KEM-512 alone was reported as required, with the server's own choice checked.
- strongSwan connecting to listening mode with the same ML-KEM-768 proposals was reported the same way.
- strongSwan 6.2.0 (Debian sid, 2026-12-25) behind a firewall that dropped everything after 1 to 60 packets: always *Unknown*, in 2 to 3 seconds with a 1 second timeout. Before, it was wrongly *No PQ* when cut off within the first 5 packets, and took up to 3 minutes.
- Which one the server chooses when a client offers ML-KEM first and classical second (2026-12-22): strongSwan 6.0.6 (AlmaLinux 10) goes by the order of its own proposals, and FortiOS 8.0.3 (FortiGate virtual machine) by the client's. With ML-KEM optional, both were reported correctly: *Classical preferred* for strongSwan with a classical proposal first, and *PQ with fallback* for the FortiGate.
- Libreswan 5.4.2 (AlmaLinux 10, 2026-12-23), set to ask every client for a cookie: its groups (ECP-256, ECP-384 and MODP-2048), ciphers, PRFs and integrity algorithm matched its settings. It accepts the cookie only with the rest of the message unchanged, which earlier versions of Hordwise did not do. They reported no answer.
- Other vendors have not been tried.

### SSL VPN portals

- FortiGate virtual machine, FortiOS 8.0.3 (2026-12-22): the VPN's web portal on port 10443. TLS 1.2 and 1.3, and 11 key establishment groups, five of them with ML-KEM: exactly those in its settings (`tls-groups`). It prefers ML-KEM on its own (`MLKEM1024` first). Nothing answered over DTLS on that port. The admin page on port 443 has a list of its own, with `X25519MLKEM768` only.
- The same FortiGate's admin page on port 443 (2026-12-23) answers about 25 quick connections, then hangs up on most until they slow to about ten a second. Hordwise slows down and reads everything, in about 7 seconds, three scans in a row.

### PPTP

PPTP is detected automatically on port 1723, or scanned with `--protocol pptp`. Hordwise only detects it: it sends one Start-Control-Connection-Request, then a polite Stop; no login. PPTP has no public-key cryptography, and is classified as a whole through the primitive `PPTP`.

- PoPToP `pptpd` 1.4.0 (Debian 12 package), port 1723: accepted the control connection and reported host name `local`, vendor `linux`, firmware revision 1 (PoPToP's fixed values).
- Its per-connection process exited after the Stop request.
- A server that refuses the connection (it still counts as PPTP) is only tested with a stand-in.

### SMB

SMB is detected automatically on port 445, or scanned with `--protocol smb`. Each server was also asked by a separate script, which found the same.

- Windows Server 2016 (2027-01-02), as installed: SMB 1, 2.0.2 to 3.1.1, and AES-128 ciphers only.
- Windows Server 2019: the same without SMB 1.
- Windows Server 2022, 2025 and the 2028 preview: no SMB 1, AES-128 and AES-256 with GCM and CCM, and a choice of three signing algorithms.
- Samba 4.16.11 on FreeBSD 15.1, with five different settings: 2.0.2 to 3.1.1 by default, and the same ciphers and signing algorithms as Windows Server 2022. SMB 1 appeared with `server min protocol = NT1`. With SMB 3.1.1 and AES-256-GCM alone, nothing else was listed. With `server smb encrypt = off` no cipher was, and with SMB 3.0.2 as the newest version, AES-128-CCM alone.
- Samba 4.23.13 on openSUSE Leap 16.1, with the same five settings: the same, but without AES-GMAC signing. It refused SMB 1 even with `server min protocol = NT1`.
- Samba 4.23.6 on Ubuntu 26.04, with the same five settings: as on openSUSE, but it accepted SMB 1 when set to.

### OpenVPN

- OpenVPN 2.6.14 on Linux over UDP and TCP, with identical results, and 2.7.5 in [OPNsense 26.7](#opnsense-267).
- A Debian server (2026-12-25) that stopped answering after 3 to 50 packets: *Unknown* each time, in 6 to 12 seconds.
- With 5% to 20% of packets lost in both directions (2026-12-25), 13 scans: no wrong key establishment verdict. Nine found less than a scan without loss. Every report of this server, with loss or without, says that some offers were not answered.
- `tls-auth` (SHA1, SHA256, SHA512) and `tls-crypt` servers, with `--openvpn-key FILE`.
- `tls-crypt-v2` servers (OpenVPN 2.7.10, 2026-12-26) over UDP and TCP, with a client's key and with the server's, and with `force-cookie` and `allow-noncookie`.

## QUIC and DTLS

### QUIC and HTTP/3

QUIC runs over UDP and is scanned with `--protocol quic`. It is also scanned automatically when an HTTPS server advertises HTTP/3 with `Alt-Svc`.

- nginx 1.31 (official Alpine image, OpenSSL 3.5): the groups reported matched its settings, and openssl's QUIC client agreed on those checked.
- Without `reuseport`, ML-KEM offers were answered only some of the time.
- Caddy 2.11.9: the groups matched `openssl s_client` for default and restricted settings; scanned by IP address it needs `--sni NAME`.
- IIS on Windows Server 2028 preview given the header `Alt-Svc: h3=":443"; ma=86400` (2026-12-13): the HTTPS scan read it and scanned QUIC on UDP 443 in the same run (HTTP/3 and SMB over QUIC, the same three ML-KEM groups as TCP), and the readiness report gave it its own line; by IP address without `--sni` the QUIC handshake was refused (CONNECTION_REFUSED), and its summary was *unknown*.
- IIS sends no `Alt-Svc` by default.
- Caddy 2 (2026-12-25) behind a firewall that dropped everything after 4 to 70 packets: *Unknown* wherever it was cut off. Before, it was wrongly *PQ only* when cut off between the ML-KEM offers and the classical ones.
- The same server, asked by its address alone (2026-12-23), refuses with `CONNECTION_REFUSED`, the code a busy server also uses, and not with a TLS alert. Hordwise now says it could be either, and never takes it as a *no* for a key establishment group. With `--sni`, HTTP/3 and SMB over QUIC were reported as before.
- A list with both `172.28.135.60 443` and the same with `protocol=quic` (both `sni=server2028.pqc.test`), 2026-12-13: QUIC was scanned twice (by advert and on its own) and the readiness report showed one QUIC line.
- An OpenSSL 3.5 `s_server -dtls1_2` on AlmaLinux 10 FIPS scanned with `--protocol quic` (2026-12-13): no QUIC answer, after which DTLS was tried and the port scanned as DTLS 1.2 with its certificate; `s_server` serves one client at a time, and must be fresh for the one-hello check to be answered.
- Envoy 1.31 to 1.40, and 1.41 in development (official Docker images, 2026-12-25), each with several settings: up to 1.38 *No PQ*, from 1.39 X25519MLKEM768 as well. Only 1.41 followed its `ecdh_curves`, which Envoy's own release notes for 1.41 agree with. No other QUIC client was used to compare.
- Caddy 2 with 5%, 10% and 20% of packets lost in both directions (2026-12-25): 71 scans in 75 were complete, the other four said what was missing, and none was wrong.
- CDNs, other QUIC servers and DNS over QUIC have not been tried.

### DTLS

DTLS runs over UDP and is scanned with `--protocol dtls`.

- libcoap 4.3.4 `coap-server` (Debian 13), CoAP over DTLS on port 5684, built with OpenSSL 3.5.10: DTLS 1.2 only, 11 cipher suites, which matched `openssl s_client -dtls1_2` trying each suite (11 of 11); curves x25519, x448 and P-256; the certificate read.
- With GnuTLS 3.8.9 (the other libcoap build): DTLS 1.0 (two CBC suites) and 1.2, five curves; its version list was only confirmed as far as `gnutls-cli` reaching the certificate exchange.
- OpenSSL 3.5's own DTLS server (`openssl s_server`) cannot be scanned reliably, as it serves one client at a time.
- Net-SNMP 5.9.4 `snmpd` over DTLS (UDP 10161, ECDSA P-256 certificate, OpenSSL 3.5.10): DTLS 1.2 only, 7 cipher suites, five curves, the certificate read, no problems; it took 11 to 13 seconds (20 before the waits were shortened, 6 with the shorter waits alone), because DTLS 1.0, DTLS 1.3 and the end of each list are met with silence, and a silent probe is made twice at 1.5 seconds each.
- With 10% packet loss on the server, 8 scans in 8 were complete with the second try and 5 in 8 without it.
- Packets lost at random in both directions (2026-12-25), OpenSSL and wolfSSL servers: no wrong key establishment verdict. With 5% or 10% lost, 100 scans in 102 were complete and the other two said what was missing. With 20% lost, 28 in 36 were complete, seven said so and one did not.
- ocserv 1.3.0 (OpenConnect VPN): **cannot be scanned**.
- Its UDP port ignores every client that has not already logged in over TCP (`gnutls-cli --udp` with a PSK was not answered either). The report says nothing answered, after 15 seconds.
- Pre-shared-key servers (2026-12-10): libcoap (OpenSSL build) started with `-k`: DTLS 1.2, six PSK suites (five plain PSK, one `ECDHE_PSK`) listed with no certificate; a unit-test server that accepts only a plain PSK suite has the *no public-key cryptography* note.
- The `ECDHE_PSK` suite's five curves are listed too (2026-12-10; an OpenSSL client was refused at once for two curves not listed, and passed the hello for two that were).
- `DHE_PSK` is covered by a unit test only.
- wolfSSL 5.9.4 example server (built with DTLS 1.3 and ML-KEM): DTLS 1.3 with three cipher suites, twelve groups of which X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 are post-quantum hybrids (the same three its own client could negotiate), and the signature scheme of its ECDSA P-256 certificate; it asks every client for a cookie first, which the scan answers.
- Its DTLS 1.2 mode scanned in full (7 suites, three curves, the certificate).
- The example server serves one client at a time. It was run behind a small relay that starts one per client.
- Cut off after 3 to 50 packets (2026-12-25), wolfSSL 5.9.4 and OpenSSL's `s_server -dtls`: never *No PQ* any more. Before, wolfSSL was wrongly *No PQ* when cut off after 6, 10 or 16 packets.
- DTLS 1.3 certificates (2026-12-26): read from OpenSSL 4.1.1's `s_server` (RSA and ML-DSA-65 certificates, with AES-256 and ChaCha20) and wolfSSL 5.9.6's example server (AES and ChaCha20), each behind the relay. Nine groups were found for OpenSSL with its usual settings.
- DTLS 1.3 servers with one key establishment group (OpenSSL 4.1.1, 2026-12-26): P-384, P-521, X25519, MLKEM1024 and SecP384r1MLKEM1024 each scanned in full. For X448 alone, the signature schemes and the certificate are not read.
- Not tried: VPN data channels other than ocserv.
- With this server's ECDSA P-256 certificate the curve scan first missed P-384 and P-521 (it also did over TCP); fixed 2026-12-10, see [TLS 1.2 curves](#tls-12-curves-with-an-ecdsa-certificate)

### OPNsense 26.7

- Web interface: TLS 1.2 and 1.3 with X25519MLKEM768. SSH (OpenSSH 10.3)
  offers `mlkem768x25519-sha256` first.
- IPsec (strongSwan 6.0.7) with the *default* proposal: the report matched.
  strongSwan's configured list. It includes 3DES and SHA-1, and no ML-KEM.
  The settings offer no post-quantum proposal to choose, although
  strongSwan itself supports ML-KEM.
- IPsec set to IKEv1 only: still answers IKEv2, refusing every offer, and.
  is reported that way.
- OpenVPN over UDP and over TCP with `tls-crypt`: identical results, with.
  X25519MLKEM768. UDP took 48 seconds and TCP 2. (Since 2026-12-10 the UDP scan of a nearby server takes about 24 seconds: the silence that follows a refused offer is given up on sooner, in proportion to the server's round trip time.)
- Scanning the IPsec server again within a few seconds can leave some.
  offers unanswered (strongSwan limits unfinished connections from one
  address). The report says results may be incomplete; wait a minute and
  scan again.

## Listening mode
- DTLS clients (2026-12-26): wolfSSL 5.9.6's example client offering DTLS 1.3 with SecP256r1MLKEM768 alone (*PQ only*), and with its usual groups (*PQ with fallback*). OpenSSL 3.5.10 and GnuTLS's `gnutls-cli --udp` on AlmaLinux 10 offer DTLS 1.2 only. They are *No PQ*, although GnuTLS lists three ML-KEM groups. Each stops at once when it is refused.
- VNC viewers (2026-12-26), Ubuntu 26.04 on port 5901: TigerVNC 1.15.0 takes VeNCrypt's `X509None` and offers TLS 1.2 and 1.3 with classical groups only (*No PQ*), as does its anonymous kind (`TLSNone`). With `-SecurityTypes VncAuth` it leaves, as it should. GTK's `gvncviewer` 1.5.0 asks its user for certificates before it starts TLS; without them it left.
- GTK's VNC viewer (gtk-vnc 1.5.0 with GnuTLS 3.8.13, Fedora 45, 2026-12-27), asked for certificates: TLS 1.0 to 1.3, ten classical groups and no ML-KEM (*No PQ*).
- OpenVPN 2.7.10 with OpenSSL 3.5.10 on AlmaLinux 10 (2026-12-26): over UDP and TCP, with no key, with `tls-crypt`, and over UDP with `tls-auth` (SHA-1 with a direction, SHA-512 without). It offers three ML-KEM groups first (*PQ with fallback*), and logs Hordwise's refusal as a handshake failure. With `tls-crypt-v2`, the client's key or the server's reads it, over UDP and TCP.

### TLS clients (protocol detected from the first byte of the ClientHello)

- OpenSSL 3.5.9 `s_client` and curl (OpenSSL build): versions, cipher suites, groups (X25519MLKEM768 offered first, with a 1216-byte key share), signature schemes (including ML-DSA), server name, ALPN and extensions all decoded; the report's CBOM validates against CycloneDX 1.6.
- Go's `crypto/tls` client in the tests.
- A ClientHello split over several records, GREASE values, and clients without a supported_versions list (only their newest version is known) are tested with hand-built messages.

### TLS clients on Windows (Server 2028 preview): Windows' own TLS through `curl.exe` and PowerShell, and Edge 158 without a window

- All offered TLS 1.3 and 1.2, X25519MLKEM768 first with its key share, and ML-DSA signatures.
- Windows' TLS also offered SecP256r1MLKEM768 and SecP384r1MLKEM1024 (turned on in Windows beforehand) and legacy SHA-1 signatures.
- Edge sent GREASE and Encrypted Client Hello.
- The Windows VPN client could not be tried (it would not dial on a machine with the VPN server role)

### TLS and SSH clients on Windows 11 21H2 (build 22000)

- Windows' own TLS (`curl.exe`, PowerShell): TLS 1.0 to 1.3, no post-quantum groups, SHA-1 signatures.
- Edge 158 on the same machine: TLS 1.2 and 1.3 with X25519MLKEM768.
- Built-in SSH 9.5: no post-quantum key establishment.
- Its Remote Desktop offered TLS 1.0 to 1.2.

### TLS and SSH clients on Windows 11 26H2 (build 26300)

- The same as 21H2: Windows' own TLS (`curl.exe`, PowerShell) offers x25519, P-256 and P-384 with no post-quantum group; Edge 158 offers X25519MLKEM768 and Encrypted Client Hello.
- Windows can be given one ML-KEM group (`Enable-TlsEccCurve -Name SECP256R1_MLKEM768`), which it then offers last, after the classic groups.
- Built-in SSH 9.5: no post-quantum key establishment.
- Remote Desktop: TLS 1.0 to 1.3, RSA key transport, SHA-1 signatures, no post-quantum group.

### TLS clients on macOS 26.7.3 (Intel)

- Mac apps' TLS (`nscurl`): X25519MLKEM768, x25519, P-256, P-384 and P-521, with TLS 1.2 and 1.3.
- macOS's own `curl` 8.7.1 (LibreSSL 3.3.6): no post-quantum group, and still TLS 1.0, RC4 and 3DES.

### LMTP, NNTP, ManageSieve, IRC and XMPP server-to-server clients on Ubuntu 26.04 (OpenSSL 3.5.5)

- OpenSSL's `s_client -starttls` for all five, on their usual ports and without `--protocol`: each was recognised and its TLS offer read.
- Prosody 13.0.4 connecting to another chat server, and Postfix 3.10.6 delivering over LMTP: no post-quantum key establishment offered.
- irssi 1.4.5, sieve-connect 0.90 and Perl's Net::NNTP: X25519MLKEM768 with classical fallback.
- irssi asked for the server's capabilities and used STARTTLS because `tls` was among them.

### Browsers and PuTTY on Windows 11 26H2 (listening mode)

- Chrome 159 and Firefox 162 (headless) both offered TLS 1.3 and 1.2 with X25519MLKEM768 first and its key share, and Encrypted Client Hello.
- Chrome mixed in GREASE values (left out of the report) and sent key shares for X25519MLKEM768 and x25519; Firefox sends no GREASE and added a P-256 key share.
- PuTTY 0.85 offered `sntrup761x25519-sha512`, then `mlkem768x25519-sha256`.
- Remote Desktop's own client (`mstsc`, run from the logged-on desktop; from an SSH session it sends its request and then waits) made two connections to a listener that refused the first: first offering CredSSP, then, after the refusal, TLS only (security methods 0x1).
- Both had TLS 1.0 to 1.3, x25519, P-256 and P-384 with no post-quantum group, 20 cipher suites including SHA-1 ones, and extended master secret: the same as Windows' own TLS, so on 26H2 a Remote Desktop connection is not post-quantum unless the groups are switched on.
- With `Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0` (and the two other ML-KEM groups), `mstsc` offered X25519MLKEM768 first, with its key share, in both connections, and the same machine's Remote Desktop server accepted all three groups.

### Bouncy Castle's TLS (BCJSSE), Java client and server, jars from Maven Central (bctls 1.80 to 1.87, and the FIPS edition bctls-fips 2.1.25 with bc-fips 2.1.3), on Java 27

- Clients with default settings: 1.80 offered x25519, x448, P-256/384/521, three brainpool groups and ffdhe2048/3072/4096, no ML-KEM. 1.81 to 1.85 added X25519MLKEM768 at the end, and 1.86 to 1.86.2 added SecP256r1MLKEM768 and SecP384r1MLKEM1024 too, each time with only an x25519 key share: an OpenSSL 3.5.10 server asked for X25519MLKEM768 with a HelloRetryRequest, and the client sent it. 1.87 offered X25519MLKEM768 first with its key share. 1.80 with `-Djdk.tls.namedGroups=MLKEM768,x25519` offered MLKEM768 as 0x0768, a number from before IANA's (0x0201), reported as *MLKEM768 (pre-standard number)* and classified non-compliant.
- The FIPS edition offered P-256/384/521 and FFDHE only.
- As servers, scanned by hordwise: 1.80 accepted no ML-KEM group; 1.81 accepted X25519MLKEM768, and 1.86 and 1.87 all three hybrid groups, following the client's order.

### Thunderbird 162.0 on Windows 11 26H2 (listening mode, IMAP and SMTP STARTTLS)

- Both protocols were detected and the STARTTLS conversation read (IMAP: CAPABILITY, then STARTTLS; SMTP: EHLO, then STARTTLS).
- The TLS offer was the same for both: TLS 1.3 and 1.2, X25519MLKEM768 first with its 1,216-byte key share, then x25519, P-256, P-384 and P-521, with a P-256 key share too.
- It still offers six TLS 1.2 cipher suites with RSA key transport or SHA-1, and SHA-1 signature schemes. The report lists them as non-compliant.
- The scan of the same machine finds Thunderbird's `nss3.dll` as NSS 3.134 with ML-KEM.

### Remote Desktop between two Windows machines, end to end (Windows 11 26H2 `mstsc` with the ML-KEM groups switched on, to the Windows Server 2028 preview)

- Read from a packet capture: the client offered X25519MLKEM768 first with a 1,216-byte key share, and the server chose X25519MLKEM768 (1,120-byte share) in both the TCP connection and the TLS handshake that Remote Desktop's UDP channel carries inside its own protocol.
- Both channels were post-quantum.
- Without the setting on the client, the server chooses x25519.

### Windows built-in VPN client, IKEv2 (Windows 11 21H2, default settings, port 500)

- 18 proposals, every one with 1024-bit Diffie-Hellman only (3DES and SHA-1 among them, AES-GCM too), no post-quantum key establishment; Windows' vendor IDs recognised.

### Windows built-in VPN client, IKEv2 (Windows 11 26H2, default settings, port 500)

- The same offer as 21H2: 18 proposals, every one with 1024-bit Diffie-Hellman only (3DES and SHA-1 among them), no post-quantum key establishment.

### SSH clients that send their banner straight away

- OpenSSH for Windows 9.5 (no post-quantum key establishment offered).
- OpenSSH 10.0p2: key establishment (mlkem768x25519-sha256 first), host key algorithms and the client markers (`ext-info-c`, strict key exchange) decoded; CBOM validated.
- Go's `x/crypto/ssh` client in the tests.

### SSH clients that wait for the server's banner (PuTTY, for example): a client that sends nothing for 2 seconds is taken to be one, and is sent an SSH banner

- stand-in client only; PuTTY itself not yet tried.

### STARTTLS: SMTP, IMAP, POP3, FTP

- `openssl s_client -starttls` (OpenSSL 3.5.9) and curl 8.14 (`--ssl-reqd`): all eight decoded, X25519MLKEM768 offered first; the SMTP client's CBOM validates against CycloneDX 1.6.

### STARTTLS: XMPP

- `openssl s_client -starttls xmpp` (detected from the stream opening; the domain asked for is recorded)

### STARTTLS: LDAP

- OpenLDAP 2.6 `ldapsearch -ZZ` and `openssl s_client -starttls ldap`

### STARTTLS: PostgreSQL

- psql 18.7 (`sslmode=require`) and `openssl s_client -starttls postgres`

### STARTTLS: MySQL / MariaDB

- MariaDB 11.8 client (`--ssl`) and `openssl s_client -starttls mysql`

### STARTTLS: SQL Server

- Microsoft `sqlcmd` with ODBC Driver 18.7 (from the SQL Server 2025 Linux image): the usual mode (TLS inside TDS 7.x pre-login packets) and strict mode (`-N s`, TLS from the first byte, detected as TLS).
- Both offered TLS 1.3 and 1.2 and the ALPN name `tds/8.0`, but no post-quantum groups (the image's OpenSSL 3.0 has none)

### STARTTLS: RDP

- FreeRDP 3 (`xfreerdp3 +auth-only`): offered TLS, CredSSP and early user authorisation; Hordwise picks CredSSP.

### IKEv2 VPN clients (UDP; `--protocol ike`, or automatic on ports 500 and 4500)

- strongSwan 6.0.7 on port 4500 (with the NAT-traversal marker): the default proposals (13 groups, AES-CBC/CTR, Camellia, AEAD ciphers, PRFs, integrity), the key sent (P-256, 64 bytes), RFC 7427 signature hashes and announced features all decoded.
- A post-quantum proposal (X25519 with optional ML-KEM-768 in additional key exchange round 1, and P-384 with required ML-KEM-1024) decoded, with the intermediate exchange (RFC 9242) announced.
- The client receives NO_PROPOSAL_CHOSEN and gives up.
- CBOMs validate against CycloneDX 1.6.
- strongSwan 6.0.6 (AlmaLinux 10, 2026-12-13): its default proposal's Camellia-CCM (IDs 25 to 27, RFC 5529, all three key lengths) named, where earlier versions of the scanner showed *unknown*

### IKEv1 VPN clients (Main and Aggressive Mode)

- strongSwan 6.0.7 in Aggressive Mode: each transform listed (*AES-CBC 256-bit, SHA2-256, pre-shared key, MODP-2048*), IKEv1 as a whole classified non-compliant, vendor IDs (XAUTH, DPD, fragmentation, NAT-T) named.
- Main Mode with the scanner's own probe in the tests.

## Other checks

| Feature | Tested with |
| --- | --- |
| Repeat scans of OpenSSH (2026-12-16) | 9.9 on AlmaLinux 10, default settings: after about three quick scans it dropped the host key connections, then answered `Not allowed at this time`. It recovered after a few minutes. It says the same while too many connections, from anyone, are waiting to log in (`MaxStartups`; tried 2026-12-23). |
| Repeat IKE scans | strongSwan: the fifth quick scan was not answered; half a minute was enough. |
| HTTPS redirects | nginx: a TLS 1.3-only portal redirecting to a gateway that also accepts TLS 1.2, and a JavaScript redirect then a meta refresh; Go's HTTPS server in the tests. |
| `nmap-to-list` | nmap 7.95. |
| Environment CBOM | Three nginx servers, an OpenSSH server, an unreachable target and a listening-mode client; it validates against CycloneDX 1.7 (2026-12-12; 1.6 before). |
| Machines and sites | A local TLS server scanned as two machines and at two sites. |
| Machine ID | Read on Linux, Windows, FreeBSD and macOS. |
| macOS 26.7.3 on Intel (2026-12-22, a virtual machine) | Scanning, listening, and a scan of the machine itself, as an ordinary user and as root. The SSH settings reported agreed with `ssh -G`. On Apple silicon the automated tests pass (2026-12-23), but no real scan has been tried. |
| Connection features (2026-12-12) | A local mail server (port 25) and a local RDP server (port 3389), which do encrypt-then-MAC; www.google.com, which does not; none stapled OCSP, and all refused compression. Go's server in the tests, with stapling and session tickets. |
| Retrying with ALPN names | A stand-in only; no real product that needs it has been found. |

## Next

- [The front page of the guide](../README.md): every guide and reference page.
- [Supported protocols](../reference/protocols.md): what can be scanned.
- [Scanning services](../reference/service-scans.md): how to run a scan.
