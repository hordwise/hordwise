# Scanning services

Everything about scanning a service from the network. To scan a list for the first time, start with
[Scan many services](../guides/scan-many-services.md).

## Contents

- [Ways to name a service](#ways-to-name-a-service)
- [Reading the results](#reading-the-results)
- [Protocols](#protocols)
- [HTTPS redirects](#https-redirects)
- [HTTP/3](#http3)
- [Scanning many services](#scanning-many-services)
- [Limits](#limits)
- [Next](#next)

## Ways to name a service

```sh
hordwise example.com 443
hordwise example.com:443                 # the same
hordwise [2001:db8::1]:22                # IPv6 goes in square brackets
```

The full command is `hordwise scan example.com 443`, and you can leave `scan` out. You need it only for
a host with the name of a command, such as `hordwise scan host 443`.

A scan usually takes a few seconds and 50 to 80 connections. [Commands and
options](commands.md#options-for-scanning-a-service) lists the options.

## Reading the results

[Understand the results](../start/results.md) explains the three answers. A full report then lists what
meets your [security policy](policies.md), what does not, and the details: versions, key establishment,
cipher suites, signature schemes, certificates and problems.

*Authentication* can also be *PQ*, *PQ with fallback* (the service has both kinds of certificate or
host key), or *Not checked* for VPN (IKE) servers.

### Signatures

The signature schemes that a server accepts depend on its certificate, as
it can only sign with the key in it.

### Order of preference

The report says who chooses the cipher suites and key establishment groups:

| The server | The list shows |
| --- | --- |
| Enforces its own order | What it prefers |
| Follows the client's order | The order Hordwise offered, best first |

A TLS 1.3 client can send a key for one group in advance. The server may then
use that group to save time.

If a server ranks a classical group (such as x25519) above a post-quantum one,
a client that offers both is given the classical one. The answer is then
*Classical preferred*. The order is usually in the server's settings.

For SSH, the client's list always decides. For IPsec VPNs, see
[what an IKE scan tells you](protocols.md#what-an-ike-scan-tells-you).

## Protocols

Most protocols are detected automatically. Some switch from plain text to TLS partway through (STARTTLS). Where detection goes by the port
number, and your server uses another port, add `--protocol NAME`:

```sh
hordwise example.com 443 --protocol quic
```

| What | NAME | Detected automatically |
| --- | --- | --- |
| TLS (HTTPS, LDAPS, IMAPS, SSL VPN portals and anything else that starts with TLS) | `tls` | Yes (the default) |
| SSH | `ssh` | Yes |
| SMTP, IMAP, POP3, FTP with STARTTLS | `smtp`, `imap`, `pop3`, `ftp` | Yes |
| NNTP (news), ManageSieve (mail filters) | `nntp`, `managesieve` | Yes |
| LMTP (mail delivery) | `lmtp` | On port 24, or if its greeting says LMTP |
| IRC | `irc` | Yes, and on port 6667 |
| MySQL, MariaDB | `mysql` | Yes |
| PostgreSQL | `postgres` | Port 5432 |
| SQL Server | `mssql` | Port 1433 |
| LDAP StartTLS | `ldap` | Ports 389 and 3268 |
| RDP (Remote Desktop) | `rdp` | Port 3389 |
| XMPP: clients, server to server | `xmpp`, `xmpp-server` | Ports 5222, 5269 |
| VNC | `vnc` | Yes; silent servers on ports 5900 to 5909 |
| IKEv2 / IPsec (UDP) | `ike` | Ports 500 and 4500 |
| QUIC, such as HTTP/3 (UDP) | `quic` | No, except when [a web server advertises it](#http3) |
| DTLS (TLS over UDP) | `dtls` | UDP ports 5684, 5683, 2083, 10161, if nothing answers on TCP |
| OpenVPN (UDP or TCP) | `openvpn` | Port 1194 |
| Oracle Net (detection only) | `oracle` | Port 1521 |
| PPTP VPN (detection only) | `pptp` | Port 1723 |
| SMB (Windows file sharing, Samba) | `smb` | Port 445 |
| SPICE (screens of virtual machines) | `spice` | Yes without TLS. With TLS, on ports 5900 to 5999 and 61000 to 61999. |
| [RustDesk](machine-remote-access.md#what-a-network-scan-shows) | `rustdesk` | Ports 21115 and 21116. Direct IP access, on any port. |
| [Citrix desktops](machine-remote-access.md#citrix) | `citrix` | Yes without TLS |

Listening mode
(`hordwise listen`) does not understand clients of `xmpp-server`, `nntp`,
`managesieve`, `irc` or `lmtp`. For NNTP, scan the reader service (`nnrpd`),
not INN's feed port.

[Supported protocols](protocols.md) says which real products each has been tested
with, and what is not supported (such as WireGuard).

### OpenVPN

Hordwise scans the whole TLS control channel, over UDP first and then TCP,
with no login. Over UDP it takes about 25 seconds on a nearby server, because
the answer to a refused offer is silence.
It cannot see the cipher that encrypts the traffic.

A server that uses `tls-auth` or `tls-crypt` ignores anyone without its shared
key (*no OpenVPN reply*). Give the key file:

```sh
hordwise vpn.example.com 1194 --openvpn-key ta.key
```

The key never appears in a report.
For `tls-crypt-v2`, give a client's key or the server's. On port 1194, if nothing answers as OpenVPN
and you gave no key, the server is detected as on any other port.

### QUIC

The report shows the certificate, the cipher suite chosen, whether ML-KEM is
chosen, and the key establishment groups: X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024, X25519, P-256, P-384 and P-521. It lists no signature
schemes.

If nothing answers as QUIC, Hordwise tries DTLS on the same port, because
UDP 443 serves both. An SSL VPN's DTLS channel (Cisco AnyConnect, ocserv,
Fortinet) answers only logged-in clients. Scan the VPN's TCP port instead.

If ML-KEM offers are not answered, readiness is *unknown*: a server or firewall
may mishandle the larger first message. For nginx, check that `listen ...
quic` has `reuseport`.

### DTLS

| DTLS version | What the report shows |
| --- | --- |
| 1.0 and 1.2 | Cipher suites, curves, signature schemes and certificate |
| 1.3 | The same |

Pre-shared-key (PSK) suites, common with CoAP, are tried too. A server that
accepts only plain PSK has no certificate and no public-key cryptography, and
the report says so.

A scan often takes 10 to 15 seconds, as a server may refuse with silence. On a
network that loses many packets, it can miss results.

### SMB

```sh
hordwise fileserver.example.com 445
```

```text
Key establishment:  Not applicable (SMB has no public-key cryptography of its own. Its keys come from the
                    login)

  VERSION          SIGNS WITH    POLICY COMPLIANCE
  ---------------  ------------  ---------------------------
  SMB 3.1.1        AES-CMAC      compliant
  SMB 3.0          AES-CMAC      compliant
  SMB 2.0 and 2.1  HMAC-SHA-256  compliant
  SMB 1            MD5           non-compliant (MD5: broken)
```

The report lists the versions that a file server accepts, what signs the messages of each, and its ciphers. Hordwise
sends only the first message of a connection, about 12 times, and never logs in.

- **SMB 1** is the finding to look for. It signs with MD5, which is broken.
- ***Not applicable*** means that there is no key establishment to judge. The keys come from the login, which uses a
  password or Kerberos.
- **Whether the server requires encryption** shows only after a login, and the report cannot say. A
  [machine scan](machine-vpn-disk.md#file-sharing-smb) of Windows or Samba shows it.
- **SMB over QUIC** uses TLS. Scan UDP port 443 with `--protocol quic`.

### Remote Desktop

Hordwise scans the TLS of a Remote Desktop server, then asks whether it also accepts the older encryption that Remote
Desktop had before TLS. It makes up to five more connections, and never logs in.

- **Most servers refuse it**, and a note says so.
- **A server that accepts it** has a part of its own in the report, *Remote Desktop without TLS*. It lists the ciphers,
  Triple DES and RC4, which are non-compliant, and the size of the RSA key that protects the session.
- **The readiness answer counts both parts**, as the client chooses which to use.
- **An RD Gateway** is ordinary HTTPS. Scan port 443, and UDP port 3391 with `--protocol dtls`.

A [machine scan](machine-remote-access.md) shows the same from the settings.

### SPICE

QEMU, Proxmox and libvirt use SPICE for virtual machines' screens.

- **Without TLS**, the report lists the connections that the server accepts, such as the screen.
  Anyone on the way can read them, and key establishment is *No PQ*.
- **The password** is encrypted with a 1,024-bit RSA key, which is non-compliant.
- **With TLS**, on a port of its own, the report is any TLS service's.
- **Proxmox** opens SPICE to its own machine only. A [machine scan](machine-services.md#connect-to-the-services) can
  reach it.

### Other notes

- **VNC:** each security type is reported, and no password is sent. Hordwise makes
  two TLS handshakes at most, as VNC servers block addresses that keep connecting without
  logging in (TigerVNC after 5 times). Anonymous TLS counts as classical. A type is judged by the
  cryptography it uses. For a plain VNC password that is DES, which is broken. One with no
  cryptography is *not assessed*, as encryption is optional in VNC. If the server offers
  post-quantum TLS beside it, key establishment is *Encryption optional*.
- **macOS Screen Sharing** is VNC with Apple's own logins, such as SRP (Secure Remote Password). None is
  post-quantum. The session is encrypted only if the viewer asks for it, which a scan cannot see.
- **IKEv1** is non-compliant only if the server accepts an IKEv1 offer. Its
  algorithms are not listed.
- **SQL Server** is scanned in both TLS modes (the usual one and TDS 8.0), each
  in its own section, which takes about twice the connections. See
  [SQL Server and TLS 1.3](#sql-server-and-tls-13).
- **Oracle Net and PPTP** are each non-compliant as a whole, as they have no
  modern public-key cryptography to list.
- **A PPTP answer does not prove that anyone can connect.** Windows can answer on port 1723 even if PPTP is turned
  off. A [machine scan](machine-vpn-disk.md#windows-vpn-server) of that server shows whether it is on.

### SQL Server and TLS 1.3

Expect *TLS 1.3: no* in the usual mode on most servers. Microsoft documents TLS
1.3 as needing TDS 8.0, though SQL Server 2022 on Linux offers it in both.
SQL Server's Linux images have no ML-KEM. On Linux, its own setting may allow
TLS 1.0 and 1.1 while the system refuses them; the scan shows what is accepted.

A server that refuses strict mode logs error 17821 about five times.
`--protocol tls` scans strict mode only.

### Busy and cautious servers

| Server | What happens |
| --- | --- |
| Mail, FTP and MySQL saying they are busy | Hordwise waits 1, 2, then 4 seconds and retries. |
| Mail servers that greet late | Found, but the scan takes longer. `--protocol smtp` saves some of the time. |
| Silent servers (SQL Server, RDP, LDAP and others) | Detection takes 2 seconds longer; `--protocol NAME` skips the wait. |
| Servers that need ALPN (an application's name), or refuse the host name | The scan retries with common ones, then without a host name. |
| Servers that hang up on quick connections (FortiGate) | The scan slows down, and says so. |
| OpenSSH 9.8 and later | It may refuse a repeat scan for a few minutes, and host keys may be missing. |
| strongSwan | It ignores an address for about 30 seconds after several quick IKE scans. |

**MySQL and MariaDB can block the scanning machine.** After 100 unfinished
connections (`max_connect_errors`) they refuse the address, and anything else
behind it, until an administrator runs `FLUSH HOSTS` or
`mariadb-admin flush-hosts`. A scan makes about 50 to 80, and the count carries
over: **a second scan can be blocked**. Before scanning again, raise the
limit (to 1000, say). Servers with `skip-name-resolve` never block.

## HTTPS redirects

After a TLS scan, Hordwise makes one web request. If the page sends visitors
elsewhere, as VPN portals often do, the report says where. It finds HTTP
redirects, meta refresh tags and simple JavaScript redirects (the JavaScript is
never run).

To scan the destination too:

```sh
hordwise vpn.example.com 443 --follow-redirects
```

Only redirects within the same domain are followed, at most three in a row, and
a circle is scanned once. Redirects to plain HTTP, or that happen after a login,
are not scanned. An address that JavaScript builds from pieces is missed.
`vpn.example.com` may lead to `gw2.example.com`, but not to another company's
server. Each destination has its own answers in the summary, and its report appears below the first.

*Same domain* follows the [Public Suffix List](https://publicsuffix.org):
`one.herokuapp.com` to `two.herokuapp.com` is not followed. For a shared hosting provider missing from that list, those redirects would be followed too.

### When the request is made

Some services log or print a request they did not expect. By default it is made
only where web servers usually listen: 443, 444, 4433, 4443, 8443, 9443 and
10443.

```sh
hordwise vpn.example.com 7443 --redirect-check on          # a portal on an unusual port
hordwise scan --targets services.txt --redirect-check off   # never make the request
```

Elsewhere the report says so, but still names a server HTTPS if the handshake
shows it. The request is never made
by default on ports that carry something else (mail, LDAPS, syslog,
MQTT, AMQPS, KMIP, Redis, MongoDB, SNMP).

## HTTP/3

A web server says it also speaks HTTP/3 with an `Alt-Svc` header. HTTP/3
runs over QUIC, which has its own handshake and can offer different key establishment methods.
Hordwise scans it too.

| Where | What you see |
| --- | --- |
| Full report | A QUIC report after the HTTPS one |
| The summary | An answer for each |
| [Readiness report](reports.md#post-quantum-readiness-report) | A line for each |
| [CBOM](cbom.md) | Both, with QUIC named `TLS 1.3 (QUIC on www.example.com UDP port 443)` |

If you also scanned the QUIC service on its own, the line shows the newest scan
of it.

The header is seen only when [the web request](#when-the-request-is-made) is
made. If it names another server, that is treated like a redirect. To leave
QUIC out:

```sh
hordwise www.example.com 443 --quic-check off
```

## Scanning many services

### From a list

Put one target on each line of a text file:

```text
# Comments start with #; blank lines are ignored.
www.example.com 443
mail.example.com:587 protocol=smtp
192.0.2.10 443 sni=www.example.com
[2001:db8::1]:22
10.0.0.5 443 site=london
vpn.example.com 1194 openvpn-key=/etc/keys/vpn.key
vpn2.example.com 1194 openvpn-key="C:\Keys\Head Office\ta.key"
slow.example.com 443 timeout=30s
vpn.example.com 7443 redirect-check=on
shop.example.com 443 quic-check=off
```

```sh
hordwise scan --targets services.txt
```

A setting on a line applies to that service only, and overrides the command
line. Put a value with spaces in double quotes.

| Setting | Value |
| --- | --- |
| `protocol=` | A [protocol name](#protocols) |
| `sni=` | The server name to ask for |
| `site=` | The [network](reports.md#machines-and-sites) it is on |
| `openvpn-key=` | That server's key file, relative to the folder you run in |
| `timeout=` | Above zero, such as `10s` or `1m30s` |
| `redirect-check=` | `auto`, `on` or `off` |
| `quic-check=` | `on` or `off` |

Mistakes in settings and unreadable key files are reported, with the line
number, before anything is scanned.

`--parallel N` sets how many services are scanned at once (default 4), such as
`--parallel 8`. Keep it low: some servers block clients that connect often.

One failure does not stop the rest, and the number scanned and failed is shown
at the end. You can pipe a list in: `cat services.txt | hordwise scan --targets -`.

### One page for the whole list

`hordwise scan --targets services.txt --format html` makes one page: the overview of a
[readiness report](reports.md#post-quantum-readiness-report), and then each service's report. The
worst come first, and a service that could not be scanned is listed with the reason.

`--format markdown` keeps the order of your list. `--full` prints each report as its scan finishes.

### From nmap

`hordwise nmap-to-list scan.xml` turns nmap's XML output into a list
([how to use it](../guides/scan-many-services.md#make-the-list-with-nmap)). It does not scan anything,
because probing every open port can disturb printers and industrial or medical equipment. The list also
keeps a record of what you chose to scan.

| In the list | Details |
| --- | --- |
| Ports | Every open TCP port, plus UDP 443 (QUIC), 500 and 4500 (IKE) and 1194 (OpenVPN) if you ran a UDP scan (`nmap -sU`). |
| Names | The host names you gave nmap, so that certificates match; otherwise IP addresses. |
| nmap's guess | With `nmap -sV`, the service name as a comment. Hordwise does not rely on it. |

**Risky ports are commented out**, with a warning. To scan one anyway, delete the `#` at the start of its
line.

| Left out | Ports |
| --- | --- |
| Printers | 515, 9100, 9101, 9102 |
| Industrial control | 102, 502, 1911, 2404, 4911, 20000, 44818 |
| Medical | 104, 2575, 11112 |

Services that nmap names as one of these are left out on any port: jetdirect,
printer, lpd, pdl-datastream, modbus, mbap, s7comm, iso-tsap, dnp, dnp3,
iec-104, iec104, ethernetip, enip, fox, niagara-fox, bacnet, dicom and hl7.

This is a safety net, not a guarantee. The real control is what you ask nmap to
scan.

## Limits

- **Only what Hordwise knows about is tested.** A server may accept other
  algorithms.
- **SSL 2.0 is not tested.**
- **A scan sees one moment, from one place.** A load balancer or firewall may
  answer differently elsewhere.
- **Some servers block repeated connections**, especially VNC.
- **A scan of one service stops after 20 minutes.** Most take seconds. The report then says that
  the scan stopped early.
- **Some VPN servers answer DTLS only after a login** over TCP (ocserv, tried),
  and a scan finds nothing.

## Next

- [Reports and results](reports.md): formats and the readiness report.
- [Security policies](policies.md): choose or write the standard to judge by.
- [Listening mode](listening.md): find out what clients offer.
