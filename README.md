# Hordwise

**Hordwise inventories the cryptography used across your IT infrastructure,
giving you visibility of which systems are ready for post-quantum cryptography
and which are not.**

A large enough quantum computer would break RSA and elliptic-curve
cryptography. Today these secure most network connections, sign certificates
and software, and protect the keys to some stored data. Traffic recorded or
files copied now could be decrypted once such a computer exists. Post-quantum
algorithms, such as ML-KEM, are designed to resist it. Moving to them takes
time, and begins with knowing what you have. Hordwise helps you with that
first step.

## What it examines

| Subject | Command | What Hordwise reports |
| --- | --- | --- |
| A service | `hordwise example.com 443` | The protocol versions, key establishment methods, ciphers, certificates and host keys it accepts |
| A client | `hordwise listen :8443` | What the client offers when it connects |
| The machine it runs on | `hordwise host` | Its cryptographic libraries, settings, certificates, keys, services, containers, VPNs and disk encryption |

Services may use TLS, SSH, QUIC, IPsec, OpenVPN, RDP, VNC and
[other protocols](docs/reference/protocols.md), including those of common databases and
mail systems.

## Example

This excerpt is from the report on a web server that offers a post-quantum key
establishment method (PQ) and still accepts classical ones, for clients that have nothing
else:

```text
Key establishment:  PQ with fallback (X25519MLKEM768; also accepts classical key establishment)
Authentication:     Classical
PQ readiness:       Ready
...
COMPLIANT FINDINGS
=========================================================================================================
...
  * TLS 1.3 key establishment group: X25519MLKEM768
...
  * Protocol version: TLS 1.2
    - TLS 1.2 fallback

  * 7 TLS 1.3 key establishment groups: x25519, secp256r1 (P-256), x448, secp384r1 (P-384), secp521r1
    (P-521), ffdhe2048, ffdhe3072
    - classical fallback
...
NON-COMPLIANT FINDINGS
=========================================================================================================
...
  * 4 TLS 1.2 cipher suites: TLS_RSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_128_GCM_SHA256,
    TLS_RSA_WITH_AES_256_CBC_SHA256, TLS_RSA_WITH_AES_128_CBC_SHA256
    - RSA key transport: recorded traffic is at risk
```

**Key establishment** says whether a client that prefers post-quantum cryptography
is given it. If not, traffic recorded today can be decrypted by a future quantum
computer. **Authentication** is how the server proves who it is, and **PQ readiness** takes
both into account.

Each finding is **compliant** or **non-compliant** with a
[security policy](docs/reference/policies.md). Hordwise has two, and you can write your
own:

| Policy | The question it answers |
| --- | --- |
| **Standard** (the default) | Is this as good as a well-run public system can be today? |
| **Strict** | Is this ready for the next step, which not everyone can take yet? |

Today they differ in two things. The standard policy allows classical certificates and SSH keys, as
post-quantum ones are not yet widely available. It also allows TLS 1.2 for older clients. The strict
policy allows neither.

You can also read a complete [example report](docs/examples/server-report.md),
or download the [web page version](docs/examples/server-report.html) and open
it in a browser.

## The readiness report

Each scan adds its results to a file. From that file, Hordwise produces a
single report showing whether the key establishment of each system is ready for
quantum computers, and why. It also shows how each system proves its
identity (authentication), and whether the system is ready for post-quantum cryptography as a whole.

To scan many services at once, give Hordwise a list of them. It can prepare
the list from `nmap` results.

Reports are available as text, Markdown, web pages, JSON, CSV (readiness only)
and [CycloneDX](https://cyclonedx.org/) CBOM (Cryptography Bill of Materials),
a standard inventory format.

## Installing

Hordwise is a single program file, with no database and nothing to install.
Download the file for your system from the
[latest release](https://github.com/hordwise/hordwise/releases/latest).

| System | Notes |
| --- | --- |
| Linux, Windows, FreeBSD | Tested. |
| macOS | Tested on one Intel Mac with macOS 26. On Apple silicon the automated tests pass, but no real scan has been tried. Machine scans do not read libraries or packages. |

[Install](docs/start/install.md) explains how to check
a download, how to respond to warnings from Windows or macOS, and how to build
Hordwise yourself.

## Quick start

On Linux, macOS or FreeBSD, rename the downloaded file and make it executable:

```sh
mv hordwise-linux-amd64 hordwise        # use the name of your file
chmod +x hordwise
```

Then:

```sh
./hordwise example.com 443   # scan a service
sudo ./hordwise host         # scan this machine
./hordwise report            # report on readiness
```

On Windows, type `.\hordwise-windows-amd64.exe` in place of `./hordwise`,
and run the machine scan from an administrator's terminal, without `sudo`.

A machine scan also works without these rights, and states that some things
could not be seen.

## Before you scan

- **Obtain permission.** A scan of a service makes many connections, some of them
  deliberately incomplete. They appear in logs and may trigger an intrusion
  detection system. Scan only services that you are allowed to scan.
- **Protect the reports.** They list the weaknesses of your systems.
- **Treat an absence with care.** Some servers do not answer plainly, and
  [a missing result is not a No](docs/help/troubleshooting.md#a-missing-result-is-not-a-no).

On the network, the three kinds of scan behave differently:

| Scan | Connections Hordwise makes |
| --- | --- |
| A service | To the service you name |
| A client (`hordwise listen`) | None: it waits for the client to connect |
| The machine it runs on (`hordwise host`) | None, unless you add `--probe-services`, which connects to that machine's own services |

A scan of the machine does not change it, apart from writing the results file and any report you save.

## Documentation

| Guide | Contents |
| --- | --- |
| [Your first scan](docs/start/first-scan.md) | From one command to a report on several systems. |
| [Understand the results](docs/start/results.md) | What the answers mean, and what to do. |
| [User guide](docs/README.md) | A guide for each task, help, and the reference pages. |
| [Supported protocols](docs/reference/protocols.md) | What can be scanned. |
| [What has been tested](docs/internals/tested.md) | The products Hordwise has been tried against. |
| [Security](SECURITY.md) | How to report a security problem. |

## Licence

Hordwise is available under the Apache License 2.0. See [LICENSE](LICENSE).

The program also contains libraries from other projects. `hordwise licences`
prints their licences.
