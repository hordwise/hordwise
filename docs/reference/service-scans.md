# Scanning services

This page helps you find out what cryptography your services accept, one at a
time or from a list. A service is a program that answers at an address and port, such as a website.

To scan a list for the first time, start with [Scan many services](../guides/scan-many-services.md).

## Contents

- [Quick start](#quick-start)
- [Scan one service](#scan-one-service)
- [Reading the results](#reading-the-results)
- [Protocols](#protocols)
- [HTTPS redirects](#https-redirects)
- [HTTP/3](#http3)
- [Scanning many services](#scanning-many-services)
- [Limits](#limits)
- [Next](#next)

## Quick start

Give a host name or address, and a port:

```sh
hordwise example.com 443
```

```text
example.com port 443, TLS
  Key establishment: No PQ (no post-quantum key establishment)
  Authentication:    Classical
  PQ readiness:      Key establishment not ready

Saved to hordwise.jsonl. To read the full report:
  hordwise report --name example.com:443
or, as a web page:
  hordwise report --name example.com:443 --format html
```

Only scan services you are allowed to scan.

## Scan one service

```sh
hordwise example.com:443                 # the same as above
hordwise [2001:db8::1]:22                # IPv6 goes in square brackets
hordwise example.com 443 --full          # print the full report too
```

Hordwise works out the [protocol](#protocols). A scan usually takes a few
seconds and 50 to 80 connections.

| Option | What it does |
| --- | --- |
| `--protocol NAME` | skip detection, such as `--protocol smtp` |
| `--sni NAME` | TLS only: the server name to ask for, such as `--sni www.example.com` when you scan an IP address |
| `--timeout TIME` | how long to wait for each reply (default `5s`), such as `--timeout 10s` |

The command `scan` in `hordwise scan example.com 443` is the default, and you
can leave it out. You need it only for a machine with the name of a command, such
as `hordwise scan host 443`. (`hordwise host` [scans this
machine](machine-scans.md).)

## Reading the results

This is part of a full report:

```text
Target:     example.com port 443 (IP address 192.0.2.10)
Protocol:   HTTPS (TLS)

COMPLIANT FINDINGS
=========================================================================================================

  * Protocol version: TLS 1.3

  * TLS 1.3 key establishment group: X25519MLKEM768

  * Protocol version: TLS 1.2
    - TLS 1.2 fallback

  * 2 TLS 1.3 key establishment groups: x25519, secp256r1 (P-256)
    - classical fallback

NON-COMPLIANT FINDINGS
=========================================================================================================

  * Protocol version: TLS 1.0
    - deprecated by RFC 8996
```

Start with those two lists: what is good, then what is a risk.
The verdicts come from your [security policy](policies.md). The report then
lists versions, key establishment, cipher suites, signature schemes, certificates
and problems.

### The answers

Every report starts with three lines. "PQ" is short for post-quantum: safe from a
future quantum computer. "Classical" is everything older.

**Key establishment** is how two parties agree their encryption keys
([why it matters](../start/results.md#key-establishment)):

| Answer | Meaning |
| --- | --- |
| PQ only | the server accepts only post-quantum key establishment |
| PQ with fallback | post-quantum if both sides support it, otherwise classical key establishment is used |
| Unknown | could not be determined |
| Classical preferred | classical key establishment is preferred over post-quantum |
| Encryption optional | unencrypted connections are accepted, which anyone can read today |
| No PQ | post-quantum key establishment is not supported, only classical |

*PQ with fallback* is as good as *PQ only* here.

**Authentication** is how the server proves its identity, with a certificate or, for
SSH, a host key: *PQ*, *Classical*, *PQ with fallback* for both, *Unknown*, or
*Not checked* for VPN (IKE) servers.

**PQ readiness** puts the two together, under your [security policy](policies.md):

| Answer | Meaning |
| --- | --- |
| Ready | post-quantum key establishment is used whenever both sides support it, and authentication meets the policy |
| Authentication not ready | key establishment is post-quantum, but authentication is a future risk: classical proof could be forged |
| Key establishment not ready | a security risk today: key establishment is one of the last three above |
| Unknown | one of the two is not known, and it matters |

The standard policy accepts classical certificates and host keys, as
post-quantum ones are rare. `--policy strict` does not.

### Signatures

The signature schemes that a server accepts depend on its certificate, as
it can only sign with the key in it.

### Order of preference

The report says who chooses the cipher suites and key establishment groups:

| The server | The list shows |
| --- | --- |
| enforces its own order | what it prefers |
| follows the client's order | the order Hordwise offered, best first |

A TLS 1.3 client can send a key for one group in advance. The server may then
use that group to save time.

If a server ranks a classical group (such as x25519) above a post-quantum one,
a client that offers both is given the classical one. The summary then says
*Classical preferred*. The order is usually in the server's settings.

For SSH, the client's list always decides.

### IKE (IPsec VPNs)

Hordwise offers a VPN server ML-KEM first and classical second, and reports
which one it chooses. [VPNs](protocols.md#what-an-ike-scan-tells-you) explains the
answers.

## Protocols

Most protocols are detected automatically. Some switch from plain text to TLS partway through (STARTTLS). Where detection goes by the port
number, and your server uses another port, add `--protocol NAME`:

```sh
hordwise example.com 443 --protocol quic
```

| What | NAME | Detected automatically |
| --- | --- | --- |
| TLS (HTTPS, LDAPS, IMAPS, SSL VPN portals and anything else that starts with TLS) | `tls` | yes (the default) |
| SSH | `ssh` | yes |
| SMTP, IMAP, POP3, FTP with STARTTLS | `smtp`, `imap`, `pop3`, `ftp` | yes |
| NNTP (news), ManageSieve (mail filters) | `nntp`, `managesieve` | yes |
| LMTP (mail delivery) | `lmtp` | on port 24, or if its greeting says LMTP |
| IRC | `irc` | yes, and on port 6667 |
| MySQL, MariaDB | `mysql` | yes |
| PostgreSQL | `postgres` | port 5432 |
| SQL Server | `mssql` | port 1433 |
| LDAP StartTLS | `ldap` | ports 389 and 3268 |
| RDP (Remote Desktop) | `rdp` | port 3389 |
| XMPP: clients, server to server | `xmpp`, `xmpp-server` | ports 5222, 5269 |
| VNC | `vnc` | yes; silent servers on ports 5900 to 5909 |
| IKEv2 / IPsec (UDP) | `ike` | ports 500 and 4500 |
| QUIC, such as HTTP/3 (UDP) | `quic` | no, except when [a web server advertises it](#http3) |
| DTLS (TLS over UDP) | `dtls` | UDP ports 5684, 5683, 2083, 10161, if nothing answers on TCP |
| OpenVPN (UDP or TCP) | `openvpn` | port 1194 |
| Oracle Net (detection only) | `oracle` | port 1521 |
| PPTP VPN (detection only) | `pptp` | port 1723 |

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
key ("no OpenVPN reply"). Give the key file:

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

If ML-KEM offers are not answered, readiness is "unknown": a server or firewall
may mishandle the larger first message. For nginx, check that `listen ...
quic` has `reuseport`.

### DTLS

| DTLS version | What the report shows |
| --- | --- |
| 1.0 and 1.2 | cipher suites, curves, signature schemes and certificate |
| 1.3 | the same |

Pre-shared-key (PSK) suites, common with CoAP, are tried too. A server that
accepts only plain PSK has no certificate and no public-key cryptography, and
the report says so.

A scan often takes 10 to 15 seconds, as a server may refuse with silence. On a
network that loses many packets, it can miss results.

### Other notes

- **VNC:** each security type is reported, and no password is sent. Hordwise makes
  two TLS handshakes at most, as VNC servers block addresses that keep connecting without
  logging in (TigerVNC after 5 times). Anonymous TLS counts as classical.
- **IKEv1** is non-compliant only if the server accepts an IKEv1 offer. Its
  algorithms are not listed.
- **SQL Server** is scanned in both TLS modes (the usual one and TDS 8.0), each
  in its own section, which takes about twice the connections. See
  [SQL Server and TLS 1.3](#sql-server-and-tls-13).
- **Oracle Net and PPTP** are each non-compliant as a whole, as they have no
  modern public-key cryptography to list.

### SQL Server and TLS 1.3

Expect "TLS 1.3: no" in the usual mode on most servers. Microsoft documents TLS
1.3 as needing TDS 8.0, though SQL Server 2022 on Linux offers it in both.
SQL Server's Linux images have no ML-KEM. On Linux, its own setting may allow
TLS 1.0 and 1.1 while the system refuses them; the scan shows what is accepted.

A server that refuses strict mode logs error 17821 about five times.
`--protocol tls` scans strict mode only.

### Busy and cautious servers

| Server | What happens |
| --- | --- |
| Mail, FTP and MySQL saying they are busy | Hordwise waits 1, 2, then 4 seconds and retries |
| Mail servers that greet late | detection waits 2 seconds; add `--protocol smtp` |
| Silent servers (SQL Server, RDP, LDAP and others) | detection takes 2 seconds longer; `--protocol NAME` skips the wait |
| Servers that need ALPN (an application's name), or refuse the host name | the scan retries with common ones, then without a host name |
| Servers that hang up on quick connections (FortiGate) | the scan slows down, and says so |
| OpenSSH 9.8 and later | may refuse a repeat scan for a few minutes, and host keys may be missing |
| strongSwan | ignores an address for about 30 seconds after several quick IKE scans |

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
server. Each destination's report appears below the first.

"Same domain" follows the [Public Suffix List](https://publicsuffix.org):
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
| Full report | a QUIC report after the HTTPS one |
| The summary | an answer for each |
| [Readiness report](reports.md#post-quantum-readiness-report) | a line for each |
| [CBOM](cbom.md) | both, with QUIC named `TLS 1.3 (QUIC on www.example.com UDP port 443)` |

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
| `protocol=` | a [protocol name](#protocols) |
| `sni=` | the server name to ask for |
| `site=` | the [network](reports.md#machines-and-sites) it is on |
| `openvpn-key=` | that server's key file, relative to the folder you run in |
| `timeout=` | above zero, such as `10s` or `1m30s` |
| `redirect-check=` | `auto`, `on` or `off` |
| `quic-check=` | `on` or `off` |

Mistakes in settings and unreadable key files are reported, with the line
number, before anything is scanned.

`--parallel N` sets how many services are scanned at once (default 4), such as
`--parallel 8`. Keep it low: some servers block clients that connect often.

One failure does not stop the rest, and the number scanned and failed is shown
at the end. You can pipe a list in: `cat services.txt | hordwise scan --targets -`.

### One page for the whole list

```sh
hordwise scan --targets services.txt --format html > services.html
```

The page starts with the [readiness report's](reports.md#post-quantum-readiness-report)
overview: totals, search and sorting, with a link to each
service's report. The worst come first, and a service that could not be scanned
is listed with the reason. `--format markdown` keeps the order of your list;
`--full` prints each report as its scan finishes.

To follow readiness over time, use the saved results instead:
`hordwise report`.

### From nmap

Hordwise does not search networks for services; nmap does that well. Turn
nmap's output into a list, **read it**, then scan it:

```sh
nmap -p 22,443,993,3389 -oX scan.xml 10.0.0.0/24
hordwise nmap-to-list scan.xml > targets.txt   # nothing is scanned yet
hordwise scan --targets targets.txt            # after you have read the list
```

Hordwise does not scan nmap's output directly, because probing every open
port can disturb printers and industrial or medical equipment. The list also keeps a record of what you chose to scan.

| In the list | Details |
| --- | --- |
| Ports | every open TCP port, plus UDP 443 (QUIC), 500 and 4500 (IKE) and 1194 (OpenVPN) if you ran a UDP scan (`nmap -sU`) |
| Names | the host names you gave nmap, so that certificates match; otherwise IP addresses |
| nmap's guess | with `nmap -sV`, the service name as a comment. Hordwise does not rely on it |

**Risky ports are commented out**, with a warning:

```text
192.0.2.10 443
# 192.0.2.7 9100   # LEFT OUT: often a printer, which may print what a scan sends
```

To scan one anyway, delete the `#` at the start of its line.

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
- **SSL 2.0 and SSL 3.0 are not tested.**
- **A scan sees one moment, from one place.** A load balancer or firewall may
  answer differently elsewhere.
- **Some servers block repeated connections**, especially VNC.
- **Some VPN servers answer DTLS only after a login** over TCP (ocserv, tried),
  and a scan finds nothing.

## Next

- [Reports and results](reports.md): formats and the readiness report.
- [Security policies](policies.md): choose or write the standard to judge by.
- [Listening mode](listening.md): find out what clients offer.
