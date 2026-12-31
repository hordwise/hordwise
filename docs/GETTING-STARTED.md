# Getting started

Hordwise finds the services, clients and machines that will not be ready for
post-quantum cryptography: encryption that a quantum computer cannot break.
This page takes you from a download to a first answer, and you do not need to
know any cryptography to follow it. The [user guide](README.md) has everything
else.

**Only scan what you are allowed to scan.** A scan makes many connections,
which can appear in logs or set off an intrusion detection system.

## Get the program

You need one file. Download the one for your system from the
[latest release](https://github.com/hordwise/hordwise/releases/latest).
There is nothing to install. [Getting the program](README.md#getting-the-program)
lists the files, and says how to check a download and what to do if Windows or
macOS will not run it.

The commands below are for Linux and FreeBSD. Rename the file to `hordwise`
and make it runnable with `chmod +x hordwise`. On Windows, type
`hordwise.exe` in place of `./hordwise`.

## Quick start

Scan one service, such as a website:

```sh
./hordwise example.com 443
```

Put your own server's name and port in place of `example.com 443`. Mail,
database, directory, remote desktop, SSH and VPN ports work too: Hordwise
usually works out the protocol itself. This is the summary from a real scan of
a test server on the same computer (`openssl s_server`, a TLS server with an
ordinary certificate):

```text
127.0.0.1 port 8443, HTTPS (TLS)
  Key establishment: PQ with fallback (X25519MLKEM768; also accepts classical key establishment)
  Authentication:    Classical
  PQ readiness:      Ready

Nothing was saved (--no-save). To see the full report, scan again with --full.
```

Your own scan prints the same three lines, with your server's name in place of
`127.0.0.1 port 8443`.

Every scan is saved to a file called `hordwise.jsonl` in the folder you are
in, and Hordwise prints a short summary. The file is the real result: each
scan adds a line to it, and it becomes a history that you can report on later.
Use `--save results.jsonl` to choose another file, or `--no-save` to keep
nothing.

## Reading the results

Do not worry if your first results look bleak: most services are in the same
position today, and the report says what would change each answer.

The summary has three lines. This one is from a server with no post-quantum key establishment:

```text
example.com port 443, TLS
  Key establishment: No PQ (no post-quantum key establishment)
  Authentication:    Classical
  PQ readiness:      Key establishment not ready
```

"PQ" is short for post-quantum: safe from a future quantum computer. "Classical"
is everything older.

**Key establishment** is how the two sides agree their encryption keys. It matters
most, because traffic recorded today can be decrypted once there is a large
quantum computer. This is called "harvest now, decrypt later".

| Answer | Meaning |
| --- | --- |
| PQ only | the server accepts only post-quantum key establishment |
| PQ with fallback | post-quantum if both sides support it, otherwise classical key establishment is used |
| Classical preferred | classical key establishment is preferred over post-quantum |
| Encryption optional | unencrypted connections are accepted, which anyone can read today |
| No PQ | post-quantum key establishment is not supported, only classical |

**Authentication** is how a server proves its identity, using a certificate or, for SSH,
a host key: *PQ*, *Classical*, or *PQ with fallback* if it has both. A classical one puts no
recorded traffic at risk.

**PQ readiness** puts the two together:

| Answer | Meaning |
| --- | --- |
| Ready | post-quantum key establishment is used whenever both sides support it, and authentication meets the policy |
| Authentication not ready | key establishment is post-quantum, but authentication is a future risk, as a classical certificate or host key could be forged |
| Key establishment not ready | start here: key establishment is a security risk today, as it is *Classical preferred*, *Encryption optional* or *No PQ* |

Post-quantum certificates are still rare (as of December 2026), which is why the
standard policy accepts classical ones. For what is left for later, add
`--policy strict`.

For the reasons behind them, print the full report by adding `--full`:

```sh
./hordwise example.com 443 --full
```

Below the same three lines, each thing the server accepts is marked
**compliant** or **non-compliant**. A reason after "compliant" says what would be
better. If your organisation has its own standard,
[write a policy for it](POLICIES.md).

For a page that is easier to read and to send to others:

```sh
./hordwise example.com 443 --format html > example.html
```

[This example report](examples/server-report.md) shows a server that gives
post-quantum key establishment to every client that prefers it.

## Scan the machine you are on

A network scan sees only what a service offers. To see what a machine could
offer, and what it uses as a client, run Hordwise on it:

```sh
./hordwise host --format html > machine.html
```

It sees more as root or Administrator (on Linux and FreeBSD, put `sudo` in
front).

It reads libraries, settings, certificates and installed programs, and
changes nothing. It searches the local disks, which can take a few minutes.
See [Scanning this machine](HOST.md).

## Scan many, and make one report

List the services in a text file, one `name port` on each line:

```text
www.example.com 443
mail.example.com 25
192.0.2.10 22
```

Scan them. Each result is added to `hordwise.jsonl`, and Hordwise prints
one line for each service:

```sh
./hordwise scan --targets services.txt
```

Then ask which of them are ready, and what needs doing:

```sh
./hordwise report --format html > readiness.html
```

To add machines, carry the program and the results file to each one and run
`./hordwise host`, which adds to `hordwise.jsonl` in the folder you are
in. Every scan adds to the file. A new one made with `sudo` still belongs to
you.

## Next

- [Scanning services](SERVERS.md): other protocols, lists and nmap.
- [Listening mode](LISTENING.md): which clients cannot use post-quantum yet.
- [Reports and results](REPORTS.md): CBOM, JSON and other formats.
