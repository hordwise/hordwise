# Supported protocols

This page lists what Hordwise can scan, and how far you can rely on each. If your product is not listed, do try it: a report of how it went is always welcome. To see exactly which
products were tried, and what each test showed, read
[What has been tested](../internals/tested.md).

## Contents

- [Scanned and tested](#scanned-and-tested)
- [VPNs](#vpns)
- [Should work, not tested](#should-work-not-tested)
- [Listening mode](#listening-mode)
- [Not scanned](#not-scanned)
- [Next](#next)

## Scanned and tested

Each of these has been tried against at least one real product. `--protocol NAME` picks one yourself;
see [when you need to](service-scans.md#protocols).

| Protocol | NAME | Tried with |
| --- | --- | --- |
| TLS | `tls` | OpenSSL, nginx, Caddy, HAProxy, Java and [others](../internals/tested.md#web-and-tls-servers) |
| QUIC, HTTP/3 | `quic` | nginx, Caddy, IIS |
| DTLS | `dtls` | libcoap, Net-SNMP, wolfSSL |
| SSH | `ssh` | OpenSSH on Linux and Windows, Dropbear |
| SMTP, IMAP, POP3 | `smtp`, `imap`, `pop3` | Exim, Dovecot |
| LMTP, ManageSieve | `lmtp`, `managesieve` | Dovecot |
| FTP | `ftp` | vsftpd, ProFTPD, IIS |
| FTPS (implicit) | `tls` | IIS |
| NNTP | `nntp` | INN |
| IRC | `irc` | InspIRCd; UnrealIRCd's TLS port |
| XMPP | `xmpp`, `xmpp-server` | Prosody |
| LDAP | `ldap` | OpenLDAP, Active Directory |
| PostgreSQL | `postgres` | PostgreSQL 17 |
| MySQL, MariaDB | `mysql` | MariaDB, MySQL 8.4 and 26.7 |
| SQL Server | `mssql` | SQL Server 2022 and 2025 |
| Oracle with TLS | `tls` | Oracle AI Database 26ai |
| Oracle without TLS | `oracle` | Oracle 26ai (detection only) |
| RDP (Remote Desktop), with TLS and without | `rdp` | Windows Server 2016 to the 2028 preview, xrdp, GNOME Remote Desktop, FreeRDP |
| WinRM over HTTPS | `tls` | Windows Server 2022, and the 2028 preview |
| VNC | `vnc` | TigerVNC, x11vnc, TightVNC, UltraVNC, macOS Screen Sharing |
| SPICE | `spice` | QEMU 10.2, Proxmox |
| RustDesk | `rustdesk` | RustDesk 1.5.5, RustDesk server 1.1.16 |
| Citrix desktops, without TLS | `citrix` | None yet. It follows the documentation. |
| NoMachine | `nomachine` | NoMachine 10.3.10 (Enterprise Desktop) |
| AnyDesk, direct connections | `tls` | AnyDesk 8.1.1 |
| SMB (file sharing) | `smb` | Windows Server 2016 to the 2028 preview, Samba |

## VPNs

| VPN | What the report shows | Port | NAME |
| --- | --- | --- | --- |
| IKEv2 / IPsec | Full scan, including ML-KEM. Tried with strongSwan, Windows, OPNsense, FortiGate. | UDP 500, 4500 | `ike` |
| IKEv1, L2TP over IPsec | Detected, non-compliant; algorithms not listed. | UDP 500, 4500 | `ike` |
| OpenVPN | Full TLS scan. Tried with 2.6 and OPNsense. | 1194 | `openvpn` |
| SSTP and SSL VPN portals | Scanned as TLS (below). | 443 | `tls` |
| SSL VPN data channels (DTLS) | ocserv stays silent before login; others not tried. | UDP 443 | `dtls` |
| PPTP | Detected, non-compliant: no public-key cryptography. Windows can answer even if PPTP is off. | 1723 | `pptp` |
| WireGuard | **Not scanned**. | UDP 51820 | |

**WireGuard** always uses X25519, and there is nothing to list. It ignores
anyone who does not know its public key. It is not quantum-safe without a
pre-shared key, which cannot be seen from outside.

### What an IKE scan tells you

IKEv2 adds a post-quantum exchange to a classical one, or uses ML-KEM on its
own. Hordwise offers the server ML-KEM first and classical second, and sees
which one it chooses:

| The server | Key establishment |
| --- | --- |
| Requires ML-KEM and does not allow IKEv1 | PQ only |
| Chooses ML-KEM when it is offered first, or requires it but still allows IKEv1 | PQ with fallback |
| Chooses classical although ML-KEM is offered first | Classical preferred |
| Accepts ML-KEM, but its choice could not be seen | Unknown |
| Answers other offers, but not those with ML-KEM | Unknown |

If the answer is *No PQ*, look for ML-KEM in the server's documentation. Many servers need a newer
version, and a change to the proposals in their settings.

Some servers go by their own order and others by the client's. With the second
kind, check your clients too: `hordwise listen` shows what they
[ask for first](listening.md).

A server can have other settings for callers that it knows, such as another
office. The scan sees only those for an unknown caller.

The certificate is *Not checked*, as the scan does not see the key that the server
signs in with. Under the strict policy, the PQ readiness is then *Unknown*.

### SSL VPN products

Point Hordwise at the portal's address and port. Only the TLS part is seen,
not a separate data channel. Only the FortiGate (FortiOS 8.0.3) has been tried.

| Product | Usual port |
| --- | --- |
| Microsoft SSTP (Routing and Remote Access) | 443 |
| Cisco AnyConnect / Secure Client (ASA, Firepower) | 443 |
| Fortinet FortiGate SSL VPN | 443, 10443 |
| Palo Alto GlobalProtect | 443 |
| Ivanti Connect Secure (formerly Pulse Secure) | 443 |
| Check Point Mobile Access / Remote Access | 443 |
| SonicWall SMA / NetExtender | 443, 4433 |
| Citrix NetScaler Gateway | 443 |
| F5 BIG-IP APM | 443 |
| OpenConnect server (`ocserv`) | 443 |
| SoftEther VPN | 443, 5555, 992 |

Some SSL VPNs are OpenVPN underneath: OpenVPN Access Server, Sophos Firewall,
WatchGuard Mobile VPN with SSL, pfSense and OPNsense. Scan them as
[OpenVPN](service-scans.md#openvpn). Only OPNsense has been tried.

## Should work, not tested

These are ordinary TLS from the first byte, and use the same code as the
tested TLS scan.

| Protocol | Usual port |
| --- | --- |
| HTTPS, including DNS over HTTPS, IIS, ADFS, RD Gateway | 443, 8443 |
| LDAPS, Global Catalog over TLS | 636, 3269 |
| SMTPS, IMAPS, POP3S | 465, 993, 995 |
| DNS over TLS | 853 |
| SIP over TLS | 5061 |
| XMPP over direct TLS | 5223 |
| MQTT, AMQPS, RadSec, Kubernetes API | 8883, 5671, 2083, 6443 |
| KMIP (key managers) | 5696 |
| Redis, MongoDB (with TLS on) | 6379 or 6380, 27017 |
| PostgreSQL 17+ with direct TLS (`--protocol tls`) | 5432 |

## Listening mode

[Listening mode](listening.md) reads what clients offer.

| Clients | Tried with |
| --- | --- |
| TLS | OpenSSL, curl, browsers, Thunderbird, Java's Bouncy Castle, Windows |
| SSH | OpenSSH, PuTTY |
| SMTP, IMAP, POP3, FTP | OpenSSL, curl |
| LDAP, PostgreSQL, MySQL, SQL Server, XMPP | Their usual client tools |
| XMPP server-to-server | Prosody, OpenSSL |
| LMTP | Postfix, OpenSSL |
| ManageSieve | sieve-connect, OpenSSL |
| IRC | irssi, OpenSSL |
| NNTP | Perl's Net::NNTP, OpenSSL |
| RDP | FreeRDP, Windows |
| IKEv2, IKEv1 | strongSwan, Windows |
| DTLS | OpenSSL, GnuTLS, wolfSSL |
| OpenVPN | OpenVPN 2.7 |
| VNC with TLS (VeNCrypt) | TigerVNC, GTK's viewer |

QUIC clients are not read.

## Not scanned

| What | Why |
| --- | --- |
| WireGuard | See [VPNs](#vpns). |
| Kerberos / PKINIT | Not TLS, and probing needs credentials. |
| SNMP v1, v2c and v3 | No TLS or certificates. |
| IKE authentication (certificate or pre-shared key) | Sent encrypted. |
| SSL 2.0, SSH version 1 | Not tested. |
| The cipher suites of SSL 3.0 | The report says whether a TLS service accepts SSL 3.0, which is a finding by itself. OpenVPN and VNC are not asked. |
| PostgreSQL or MySQL with TLS off | The server offers none, and the report says so. |

## Next

- [What has been tested](../internals/tested.md): versions, settings and results.
- [Scanning services](service-scans.md): how to run a scan.
- [Listening mode](listening.md): check your clients.
