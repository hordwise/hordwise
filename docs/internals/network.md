# How a network scan works

This page explains how Hordwise scans a server over the network, and how
listening mode reads what a client offers. It is part of
[How Hordwise works](overview.md), which covers the ideas behind every scan.

---

## Contents

1. [Choosing the protocol](#choosing-the-protocol)
2. [TLS](#tls)
3. [SSH](#ssh)
4. [IKE (IPsec VPNs)](#ike-ipsec-vpns)
5. [QUIC and DTLS](#quic-and-dtls)
6. [Other protocols](#other-protocols)
7. [Lists of servers and nmap](#lists-of-servers-and-nmap)
8. [Listening mode: scanning clients](#listening-mode-scanning-clients)
9. [Next](#next)

---

## Choosing the protocol

The name is looked up once, so that every probe reaches the same address. If the name
has several, Hordwise scans the first that accepts a TCP connection, trying up
to four. Over UDP the scan moves on only when
an address says nothing at all, and the report names it.

Many services speak first (SSH, SMTP, IMAP, POP3, FTP, MySQL). Hordwise
waits two seconds for a greeting, and recognises it. A silent service is
judged by its port number, and otherwise treated as TLS. Labels such as
*LDAPS* that come only from the port number are assumed, and the report
says so. `--protocol` overrides all of this.

A mail server may look up the scanning machine's name before it greets, which can take many
seconds. Once Hordwise knows that a service speaks first, it waits up to 30 seconds for the
greeting on each connection. If one never comes, it does not wait that long again.

---

## TLS

TLS has the most thorough scan, as it is where most post-quantum work
is happening.

- **How:** Hordwise writes its own TLS opening messages (ClientHellos)
  rather than using Go's TLS library, which cannot offer only chosen
  signature schemes and has no classic Diffie-Hellman. It never completes a
  handshake.
- **Versions, cipher suites, groups and signature schemes** are found by
  offering a list, noting what the server picks, removing that and asking
  again. This finds everything with few connections.
- **SSL 3.0** has one connection of its own, which comes last, in case a
  firewall blocks whoever asks for it. What it is used with is not listed.
- **Refused, or turned away?** Some servers refuse an offer by hanging up;
  others hang up on an address that connects too quickly. When a server hangs up,
  Hordwise waits a second and asks again. If it hangs up again, an offer it
  has already answered shows which of the two it is.
- **TLS 1.3 groups, including ML-KEM:** Hordwise sends no key, and the
  server has to name the group it wants. This means no post-quantum keys
  have to be made to find out whether ML-KEM is accepted. Erlang 28.3 and 28.4
  fail when they should name a post-quantum group, though they accept one from
  a client that sends its key at once. A server that refuses for an odd reason is
  therefore asked once more, with keys.
- **TLS 1.3 signature schemes** are found by offering one family at a
  time, as they are encrypted in the server's reply. These results are
  inferred, and the report marks them as such.
- **Older TLS curves** are tested in groups rather than one at a time,
  because some servers would then also change the certificate they send. A
  server that keeps choosing its certificate's own curve is asked once
  without it. If it refuses, a note says that other curves may be missing.
- **Preference:** each list is offered a second time in reverse order. If
  the server still picks the same first item, it enforces its own order,
  and the report shows that order. A server that ranks a classical group
  above a post-quantum one has a finding in the report.
- **Every certificate:** a server can hold one for each kind of key, such as
  RSA and ML-DSA. Hordwise follows one more handshake for each kind
  that the server accepts and has not shown yet, as TLS 1.3 encrypts them. A
  QUIC scan reads only the one that the server sends first.
- **Certificates** are checked against the system's trusted roots, with the
  name checked separately, so that the root is known even when the name does not
  match.
- **Cut off:** when connections could be made and then no longer can, Hordwise tries
  again: once after a timeout, twice after a refusal. Then it stops, as each
  further offer would wait for nothing and could prolong a block.
- **Site names:** a server that refuses every handshake is tried once more without
  the host name, and the report says if that was what it needed. Some servers, such as
  Caddy, choose the key establishment and only then refuse the name. Their key
  establishment is reported, and what they did not say about TLS 1.2 is *unknown*.
- **STARTTLS** protocols (SMTP, IMAP, LDAP, PostgreSQL, XMPP and others)
  first have the plain conversation that leads to TLS, on every connection.
  SQL Server carries TLS inside its own packets and is scanned twice, as its
  two modes can differ.
- **HTTPS redirects:** on common web ports one `GET /` request shows where
  users are sent, which may be another server. It is not made on unusual
  ports, because a different kind of service there (a printer, a logging
  service) might print or keep it. On a port that does not say what the
  service is, a handshake offers HTTP (ALPN) and sends nothing after it: a
  server that picks it is named HTTPS. AnyDesk is named by the certificate that it makes for
  itself.

---

## SSH

The server's first message lists every algorithm it supports, which means that one
connection is enough for the lists. It gives the key establishment methods (including `mlkem768x25519-sha256` and
`sntrup761x25519-sha512`), ciphers and MACs. One part-finished handshake
for each host key type fetches the host keys.

With `diffie-hellman-group-exchange`, the server chooses the Diffie-Hellman group, and its list does
not say how large that is. Hordwise asks for the smallest group that the server will give, which takes
one to four more connections. The report shows the size, as in *2048-bit group or larger*: a client
that asks for a larger group may be given one. If a group is under 2048 bits, the policy calls it non-compliant.

---

## IKE (IPsec VPNs)

Only the first, unencrypted exchange is used. Hordwise proposes an
algorithm together with a key for a *different* group. A reply of "wrong
key" means the algorithm is accepted, and "no proposal chosen" means it is
not. No real keys are made and the server keeps no state. ML-KEM is
tested the same way, as the first exchange and as an additional one. If it is accepted, one more
offer of the groups without it shows whether it is required: only an
explicit refusal counts, so that a lost reply never makes a server look
better than it is. In the same way, a server that never answers an offer of
ML-KEM is *unknown*, not without it.

A UDP packet can be lost. Each offer is therefore sent again until the timeout: soon at first,
going by how quickly the server has answered before, and then further and further apart.

When an offer is not answered, Hordwise repeats the one that every scan starts with,
which this server has answered before. If that is not answered either, the server has
stopped answering altogether, and the scan ends there.

If ML-KEM is accepted but not required, Hordwise also makes an offer with two
proposals: one with ML-KEM, then one without it. The answer says which the server
chose, and that is what a client that prefers ML-KEM would be given. strongSwan goes by
its own order, and FortiOS by the client's.

---

## QUIC and DTLS

These are TLS carried over UDP.

- **QUIC** is encrypted from its first packet. Hordwise completes
  real handshakes with Go's QUIC and TLS code, one for each group. It can
  only test the groups Go knows, and no signature schemes.
- **DTLS** is scanned with the same code as TLS. A translating layer turns
  each TLS message into its DTLS form and back.
- **Cut off:** if a QUIC server that has answered goes silent, Hordwise sends it one
  small offer of classical key establishment. No answer to that either ends the scan. A
  server is *PQ only* if it refused classical key establishment, never if it said nothing.
  A DTLS server that goes silent is sent the first offer it answered, twice.
- **Silence:** over UDP a refusal is often silence. The wait follows the
  measured round trip time. A silent probe is asked again once, so that a
  lost packet is not taken for a refusal. A DTLS server that sends alerts refuses in
  words, and its silence is asked about four times. If the offer of a version is still
  unanswered, the report says that the answer is not known.

---

## Other protocols

- **OpenVPN:** TLS inside OpenVPN's control channel, scanned with the TLS
  code. With `tls-auth` or `tls-crypt` the server's key file is needed. The
  key is never reported.
- **VNC:** the security types are listed before any login. At most three
  connections are made, as VNC servers block repeated ones. The TLS
  part is one handshake, which shows only what the server chose. Where that
  leaves the answer open, a second offers only the other kind of key establishment:
  classical if the server chose ML-KEM, and ML-KEM if it chose classical.
- **RDP:** TLS after RDP's own short opening exchange. A connection that asks for no TLS
  then shows whether the server accepts RDP's older encryption, and one more for each
  cipher shows which.
- **SPICE:** one connection for each part of the virtual machine asks whether the
  server accepts it without TLS. The answer also has the key for the password, and
  there is no login. TLS has a port of its own, which is scanned as usual.
- **RustDesk:** a computer with direct IP access speaks first, and its message is enough to
  recognise it. A server is asked what RustDesk programs ask to learn about their network.
  There is no login.
- **A server that leaves a connection unanswered** after it has let TLS start before is asked once more, as GNOME Remote Desktop
  does this now and then.
- **NoMachine:** each side says its version, and TLS starts at once. Port 4000 is popular for other things too, which is why
  Hordwise asks a silent server there first, and scans it as ordinary TLS unless it answers as NoMachine.
- **Citrix:** a desktop speaks first, with the name of its protocol (ICA). Hordwise reads that and hangs up.
- **SMB:** the server's first reply names one version, one cipher and one
  signing algorithm. Each question is a connection of its own, which leaves out
  what was chosen before. There is no login.
- **Oracle Net and PPTP** are only recognised. Each is classified as
  a whole, as neither has public-key cryptography to list.

---

## Lists of servers and nmap

`--targets` reads a plain list of servers. Hordwise does not scan nmap's
output directly: a scan of every open port would probe printers and
industrial or medical equipment, which can misbehave. Instead
`hordwise nmap-to-list` turns nmap's XML into a list for a person to read
and edit, with risky ports already commented out. The edited list is the
scope of the scan, and can be kept as its record.

---

## Listening mode: scanning clients

`hordwise listen` turns the scan round. Hordwise waits for a client to connect,
reads its first message (the TLS ClientHello, SSH's algorithm list or IKE's
first proposal), records what it offers, and then refuses politely. For
STARTTLS protocols it plays the server only as far as the start of TLS.
Passwords are never asked for or recorded.

This matters because a client's offer is what decides post-quantum
protection for the connections it makes, and a client cannot be scanned
from outside.

---

## Next

- [How a host scan works](machine.md): what is read on a machine.
- [Supported protocols](../reference/protocols.md): what can be scanned.
- [What has been tested](tested.md): the real products tried.
