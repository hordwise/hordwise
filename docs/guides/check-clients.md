# Check your clients

A connection is post-quantum only if both ends support it. This page shows how to find out what your
browsers, SSH clients, mail programs and VPN clients offer.

## Quick start

Start Hordwise on a machine that the client can reach:

```sh
hordwise listen :8443
```

Then connect to it with the client. For a browser, go to `https://scan-box:8443/`, with your
machine's name in place of `scan-box`.

```text
Listening on port 8443 for 1 client. To stop, press Ctrl-C.
192.0.2.10 port 49792, TLS client
  Key establishment: PQ with fallback (X25519MLKEM768; also offers classical key establishment)
  Authentication:    PQ with fallback (accepts both post-quantum and classical certificates from a server)
  PQ readiness:      Ready
```

**The client will say that the connection failed.** That is normal. Hordwise reads what the client
offers, and then refuses it. It never accepts a login, and records no password.

## Read the answers

They mean the same as [for a service](../start/results.md), but say what the client offers:

| Key establishment | What to do |
| --- | --- |
| PQ only, or PQ with fallback | Nothing. Check that your servers are ready too. |
| Classical preferred | Change the order in the client's settings. |
| No PQ | Update the client. If it is already new, look in its settings. |

## Check several clients

Use `--count` to say how many to wait for. With `0`, Hordwise carries on until you press Ctrl-C:

```sh
hordwise listen :8443 --count 0
```

Each client has one line:

```text
192.0.2.10 port 53390, TLS: key establishment "PQ with fallback", PQ readiness "Ready"
192.0.2.11 port 53396, TLS: key establishment "No PQ", PQ readiness "Key establishment not ready"
```

Then compare them on one page:

```sh
hordwise report --format html
```

Do this only on a network you trust, as anyone who can reach the port adds a result.

## Mail, database and VPN clients

Browsers and SSH clients need no more than this. Some others wait for the server to speak first, and
Hordwise has to know what they are. Name the protocol:

```sh
hordwise listen :2525 --protocol smtp
```

| Client | Add |
| --- | --- |
| Mail | `--protocol smtp`, `imap` or `pop3` |
| FTP | `--protocol ftp` |
| MySQL or MariaDB | `--protocol mysql` |
| IPsec VPN | `--protocol ike` |

If the client can use only its normal port, listen on that one. You then need no `--protocol`, but on
Linux, FreeBSD and macOS a port below 1024 usually needs `sudo`:

```sh
sudo hordwise listen :500
```

[Listening mode](../reference/listening.md#check-a-mail-database-or-vpn-client) covers the other
kinds of client.

## Next

- [Share a report](share-reports.md): send what you found to someone else.
- [Scan many services](scan-many-services.md): check the other end.
- [Listening mode](../reference/listening.md): every option, and what it cannot see.
