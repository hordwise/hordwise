# Listening mode

Everything about `hordwise listen`, which reports what a client offers. To try it for the first time,
start with [Check your clients](../guides/check-clients.md).

## Contents

- [Check a mail, database or VPN client](#check-a-mail-database-or-vpn-client)
- [The results](#the-results)
- [Reading the results](#reading-the-results)
- [Limits](#limits)
- [Reference](#reference)
- [Next](#next)

## Check a mail, database or VPN client

Hordwise usually works out what a client speaks. Some clients need a hint:

| Client | What to do |
| --- | --- |
| TLS, such as a browser | nothing |
| SSH | nothing |
| LDAP, RDP, PostgreSQL, SQL Server, IRC | nothing |
| XMPP, from a chat program or another server | nothing |
| SMTP, IMAP, POP3, FTP, MySQL, LMTP, NNTP, ManageSieve | listen on the usual port (25 or 587, 143, 110, 21, 3306, 24, 119, 4190), or add `--protocol` and its name, such as `--protocol smtp` |
| IKE (IPsec VPN), over UDP | listen on port 500 or 4500, or add `--protocol ike` |
| VNC (remote desktop) | listen on port 5900 to 5909, or add `--protocol vnc` |
| OpenVPN | listen on port 1194 for UDP; over TCP, any other port will do. For a client that uses `tls-auth` or `tls-crypt`, add `--openvpn-key` and the key file. For `tls-crypt-v2`, the server's key file reads every client |
| DTLS (TLS over UDP) | add `--protocol dtls`, or listen on port 5684 (CoAP) |

**Some clients wait for the server to speak first,** such as mail, news, FTP
and MySQL clients. Hordwise recognises them by the usual port. On any other port
it assumes SSH. Say what the client is, for example `--protocol smtp`.

```sh
hordwise listen :2525 --protocol smtp   # a mail client on an unusual port
sudo hordwise listen :500               # an IPsec VPN client
```

Ports below 1024 need administrator (root) rights, or the
`CAP_NET_BIND_SERVICE` capability. A results file that `sudo`
creates belongs to you.

Mail, database and similar clients often start in plain text and then switch
to TLS (called STARTTLS). Hordwise plays the server's part until that
switch.

## The results

Hordwise prints a full summary for a single client, and one line for each when it waits for several
(`--count`). Every client is added to the results file, `hordwise.jsonl`.

`hordwise report --name 192.0.2.10` shows a client's full report. If several clients came from that
address, such as a browser and an SSH client, it shows each one's.

`--format html` with `--count` makes one page: the readiness overview, and then each client's report.

To label the clients with the network they are on, add `--site london`. They then appear beside your
services in the environment [CBOM](cbom.md).

## Reading the results

The answers are the same three as [for a service](../start/results.md), but say what the client offers:

| Key establishment | The client offers |
| --- | --- |
| PQ only | only post-quantum key establishment |
| PQ with fallback | post-quantum first, and classical after it |
| Classical preferred | classical first, and post-quantum after it |
| Encryption optional | post-quantum, but also no encryption (a `NULL` or `none` cipher). Switch that cipher off |
| No PQ | only classical |
| Unknown | nothing Hordwise could read. Look under "Problems" in the full report |

**Authentication** says which kinds of certificate (for SSH, host key) the client accepts as proof of a
server's identity: *PQ*, *Classical*, *PQ with fallback* for both, or *Not checked* for VPN (IKE)
clients.

An IKE client is judged by its first proposal, which is the one it prefers. It is
*PQ only* if every proposal requires post-quantum key establishment.

A key establishment method marked "(pre-standard number)" comes from early ML-KEM
software. Upgrade that client, as a server that knows only the standard numbers
will not choose it.

## Limits

These are worth knowing before you rely on an answer.

- **One connection is one sample.** A client may offer something else to
  another server, or retry with older settings after a failure.
- **Certificate checking is not tested.** Hordwise sends no certificate.
- **Clients are handled one at a time.** Others wait their turn, and a silent
  one can hold them up for a few seconds longer than `--timeout`.
- **Anyone who can reach the port adds results.** Each connection, or UDP
  packet, becomes a record. With `--count 0` the results file grows for as long
  as they keep coming, and with a set `--count` strangers use it up. Listen only
  where you trust the network.
- **Some clients cannot be read:** QUIC, and VNC without VeNCrypt (VNC's TLS).
- **Some detail is hidden or skipped.** With Encrypted Client Hello you see
  the outer server name and extensions, not the hidden ones. Very old SSL 2.0
  hellos are recognised, not decoded.
- **Clients that want to log in first** are refused; the report shows the
  conversation.
- **Direct TLS** from PostgreSQL or SQL Server (strict mode) is reported as
  plain TLS.

## Reference

Give the address to wait on after the command, as in `hordwise listen :8443`.
An address of `127.0.0.1:8443` accepts only this machine.

| Option | What it does | Default |
| --- | --- | --- |
| `--count N` | stop after N clients; `0` for no limit | `1` |
| `--protocol NAME` | `tls`, `ssh`, `vnc`, `openvpn`, `ike`, `dtls`, `smtp`, `imap`, `pop3`, `ftp`, `ldap`, `rdp`, `postgres`, `mysql`, `mssql`, `xmpp`, `xmpp-server`, `nntp`, `managesieve`, `irc` or `lmtp` | `auto` |
| `--openvpn-key FILE` | OpenVPN clients' `tls-auth` or `tls-crypt` key, or their server's `tls-crypt-v2` key | |
| `--timeout TIME` | how long to wait for a client's messages | `5s` |
| `--full` | print full reports | summary only |
| `--format FORMAT` | the reports' format: `text`, `markdown`, `html`, `json` or `cbom`. Any but `text` prints full reports | `text` |
| `--compact` | with `json` or `cbom`: no indentation | |
| `--save FILE` | the results file | `hordwise.jsonl` |
| `--no-save` | save nothing | |
| `--machine NAME` | the name to save for the listening machine | its host name |
| `--site NAME` | label the network the clients are on | |
| `--policy FILE` | judge with your own policy | built-in |

## Next

- [Reports and results](reports.md): formats, the results file and the CBOM.
- [Security policies](policies.md): choose or write the standard to judge by.
- [Supported protocols](protocols.md#listening-mode): what listening mode has
  been tried with.
