# TLS libraries, Java and Windows

How `hordwise host` judges the software that makes encrypted connections, and what each version can do.
SSH has [its own page](machine-ssh.md).

## Contents

- [What is found](#what-is-found)
- [Reading the results](#reading-the-results)
- [Libraries](#libraries)
- [Java](#java)
- [Windows](#windows)
- [Programs with their own cryptography](#programs-with-their-own-cryptography)
- [Limits](#limits)
- [Reference](#reference)
- [Next](#next)

## What is found

| Kind | Examples |
| --- | --- |
| System libraries | OpenSSL and its providers, LibreSSL, AWS-LC, GnuTLS, NSS, libssh |
| Building blocks | Libgcrypt, Nettle, liboqs |
| Java | Each installation, and libraries inside Java archives |
| Windows | SChannel, .NET, WinHTTP, installed programs |
| macOS | Its own TLS, by version |
| Bundled copies | Libraries that came inside an application |
| Built into programs | Go, Rust, Chrome, Electron, Node.js |
| Settings | Crypto policy, FIPS mode, `openssl.cnf`, `java.security` |

Nothing found is ever run, only read.

The report lists these under **Software**, in the **TLS** and **SSH** sections. There is a table for each kind
(libraries, programs, runtimes such as Java, services, settings).

## Reading the results

### Post-quantum

For a TLS connection, being post-quantum depends on **ML-KEM**, a new way of agreeing encryption keys.

| Answer | Meaning |
| --- | --- |
| Ready | It can use post-quantum key establishment. |
| Not ready | It cannot. |
| Unknown | It depends on something the scan cannot see; the reason says what. |

The machine has one answer for TLS and one for SSH: **ready** (all can),
**partly** (some can), **not ready** (none can) or **none found**. The JSON
report uses `yes`, `partly`, `no`, `unknown` and `none`.

A library can have ML-KEM and still not be ready. On RHEL 9,
OpenSSL 3.5 and GnuTLS 3.8.10 have it, but the `DEFAULT` crypto policy (the
system-wide list of what is allowed) does not allow it.

The answer takes into account:

| What | Effect |
| --- | --- |
| Version | Each library and Java is judged on what it can do. |
| Crypto policy | Limits the system's OpenSSL, GnuTLS, NSS, libssh and SSH server; images have their own. |
| FIPS mode | Can remove ML-KEM (see below). |
| Settings | Java's, SChannel's and the SSH server's lists. |

**FIPS mode** is a US government security setting. In it, Red Hat's OpenSSL
has ML-KEM only from 3.5 (RHEL 9's FIPS provider is 3.0.7), and Red Hat's
Java has none, nor do programs built with its Go 1.26 or older. GnuTLS and NSS
still use ML-KEM.

### Compliance

The **policy compliance** column is what your [security policy](policies.md) says
about each item. It gives a reason when there is more to say than *no
post-quantum key establishment*, such as *end of life*. For Java and Go it also
says what else is allowed, such as SHA-1 signatures.

### Kerberos

Kerberos goes by its crypto policy list, or its settings (`krb5.conf`, a server's `kdc.conf`), in running
containers too. With no list set, nothing is shown, except in a Windows domain.

**On Windows**, the report shows the types set by group policy (*Network security: Configure encryption
types allowed for Kerberos*). If none are set and the machine is in a domain, it shows Windows' default:

| Windows | Default |
| --- | --- |
| Server 2016 to 2025, Windows 10 (1607 or later) and 11 | AES and RC4 |
| Server 2028 preview | AES |

A domain controller also lists the types it assumes for accounts that name none. An allowed type is
not always in use.

### Where software came from

| Shown | Meaning |
| --- | --- |
| `(bundled copy)` | It came with other software, and system updates do not update it. |
| `in chrome` | The library is built into that program's file. |
| `(not from a package)` | Installed by hand or by other software; system updates miss it. |
| `(and 148 other paths)` | The same file under other names (hard links), and any copies. |

FreeBSD's `/rescue` tools are an example. The JSON report has every name, in
`other_paths`. In containers and images, each name is listed.

### The order, and the second table

The order is ready, unknown, not ready.

**Other cryptography libraries**, near the end, lists what does not count
towards the answers: building blocks, copies not used for TLS and libraries
inside Java archives. The policy still judges those it has a rule for.

Botan and Mbed TLS also hold ordinary cryptography, and many programs
use only that: KeePassXC encrypts its database with Botan.
Hordwise lists a copy here only when it can show that:

| Library | Shown to be unused for TLS when |
| --- | --- |
| Botan | Programs need it, and none takes a TLS function from it (Linux and FreeBSD). |
| Mbed TLS | Programs need it, and nothing needs its TLS library, `libmbedtls`. |

This needs a search of the whole disk, and `--search-path` turns it off.

**Other non-compliant findings** appear only for a finding that no section
shows.

## Libraries

### OpenSSL

| Version | Built-in policies |
| --- | --- |
| 3.5 and later | Compliant |
| 3.0 to 3.4 | Non-compliant: no built-in ML-KEM or ML-DSA |
| 1.1 and older | Non-compliant: no longer supported (Red Hat still fixes 1.1 in RHEL 8) |

The report also shows each OpenSSL's providers (add-ons, such as the FIPS one)
and its `openssl.cnf`, wherever it is: whether it follows the crypto policy, and
any TLS settings of its own.

**A provider can give ML-KEM to OpenSSL 3.0 to 3.4**, such as `oqsprovider`
or Azure Linux's `symcryptprovider`. That OpenSSL is ready if `openssl.cnf` has it on and
names an ML-KEM group in `Groups`. The policy still marks it.

In FIPS mode, Red Hat's OpenSSL loads two itself, shown as
*loaded automatically*. Other copies ignore it. **If `openssl.cnf`
allows only the FIPS provider**, its version
decides: 3.1.2 has no ML-KEM.

A `libcrypto.dll` with no `libssl.dll` beside it, as OpenSSH for Windows
ships, cannot make TLS connections and does not count.

### GnuTLS, NSS and libssh

These follow their own lists in the crypto policy, not OpenSSL's.

**GnuTLS offers ML-KEM only when a setting asks for it.** It must also be
built with ML-KEM, from 3.8.8 on (Debian 13's is not).

| GnuTLS | Answer |
| --- | --- |
| Allowed by Red Hat's or Fedora's crypto policy | Ready. |
| The system's copy, with no crypto policy | Ready if `/etc/gnutls/config` asks for ML-KEM. |
| An image's or a container's own copy | Goes by the file or crypto policy there. |
| A bundled copy | Unknown: its settings cannot be told. |

To ask for it there, put this under `[overrides]`:
`default-priority-string = NORMAL:+GROUP-X25519-MLKEM768`. A program can also choose itself.

### Botan and wolfSSL

These read **unknown** even when they have ML-KEM.

A client starts by listing the **groups** (methods of key establishment) it can use.
It also guesses the server's choice, and sends its half of that exchange at
once, called a **key share**.

A library can list ML-KEM but guess a classical group. Many servers accept it, and
the connection is then classical.

| Library | What it does | Answer |
| --- | --- | --- |
| Botan 3.7 and later | Lists ML-KEM, guesses classical. | Unknown |
| wolfSSL 5.8 built with ML-KEM | The same. | Unknown |
| Botan 3.6 | Does not list ML-KEM unless asked. | Not ready |
| wolfSSL without ML-KEM, or 5.7 and earlier | Cannot use standard ML-KEM. | Not ready |

To be safe, the program or its settings must ask for ML-KEM to be guessed first.

### LibreSSL

4.3 and later is ready. 4.2 and earlier is not.

### AWS-LC

Amazon's library can use OpenSSL's file name, `libcrypto.so`.

| AWS-LC | Answer |
| --- | --- |
| 1.68 and later | Ready |
| 1.36 to 1.67, and FIPS 3 | Unknown: offers ML-KEM only if asked |
| Earlier, and FIPS 2 | Not ready |

## Java

Hordwise finds Java through `JAVA_HOME`, the usual Java folders, the Windows
registry and the disk search. For each it shows the version, vendor, package,
security providers, the list of trusted certificate authorities and whether it
follows the crypto policy.

| Java | Built-in policies |
| --- | --- |
| 27 and later | Compliant: offers ML-KEM in TLS by default |
| 8 to 26 | Non-compliant: no ML-KEM in TLS, unless the vendor added it |
| 7 and older | Non-compliant: no TLS 1.3 |

Java 24 to 26 have ML-KEM and ML-DSA only for programs to call, not in TLS.

**The version is not the whole story.** Vendors are adding ML-KEM to older
versions, such as 25.0.5. Hordwise therefore reads Java's own TLS code:

| ML-KEM group | Answer |
| --- | --- |
| Not there | Not ready, whatever the version. |
| On by default | Ready. |
| There, but off by default | Not ready: programs must ask for it with `jdk.tls.namedGroups`. |
| There, but the default cannot be read | Unknown, and non-compliant: scan a server that runs on it. |
| Code that cannot be read | Decided by the version. |

Two settings can remove ML-KEM. In Red Hat's FIPS mode, Java cannot use it.
`jdk.tls.disabledAlgorithms` can refuse X25519MLKEM768 or TLS 1.3.

### Other weaknesses

Java has no list of what it allows. Its settings file, `java.security`, lists
what is **switched off**: `jdk.tls.disabledAlgorithms` for connections and
`jdk.certpath.disabledAlgorithms` for certificates. Anything not listed
can be used.

Hordwise checks those two lists for twelve known weaknesses, such as TLS
1.0, SHA-1 signatures and small keys. It reports each as disabled, partly
disabled or allowed in the JSON report, and the policy judges any not
fully disabled.

### Bouncy Castle

Bouncy Castle is a Java library. Its **TLS part** (`bctls`) can replace Java's
own TLS. It has its own row, and counts in the TLS answer:

| Version | Answer | Policy rule (verdict) |
| --- | --- | --- |
| 1.87 and later | Ready | `Bouncy-Castle-TLS-with-ML-KEM` (compliant) |
| 1.81 to 1.86 | Ready | `Bouncy-Castle-TLS-ML-KEM-after-classical` (compliant, but not preferred) |
| 1.80 and older, or the FIPS edition | Not ready | `Bouncy-Castle-TLS-without-ML-KEM` (non-compliant) |

With 1.81 to 1.86, a client agrees ML-KEM only with a server that prefers it,
such as OpenSSL 3.5. As a server, every version from 1.81 gives ML-KEM to a
client that asks for it first.

The **algorithms part** (`bcprov`) is judged on whether it has ML-KEM:
`Bouncy-Castle-with-ML-KEM` or `Bouncy-Castle-without-ML-KEM`. It does not
count towards the answers, as a program does its TLS through Java unless it
chooses otherwise.

## Windows

### SChannel

SChannel is Windows' own TLS. IIS, Remote Desktop, SQL Server and PowerShell
use it. The report shows:

| Shown | Notes |
| --- | --- |
| TLS versions, as server and as client | An unset version has the default for that Windows build. |
| Cipher suites, groups, signatures | In Windows' order, from group policy if set. |
| Smallest key sizes | Only when suites that use them are on. |

Windows Server 2025 and Windows 11 24H2 and 26H2 have TLS 1.0 and 1.1 on by
default. The Server 2028 preview (build 29706) has them off, and Hordwise
assumes the same for later builds.

The standard policy accepts DTLS 1.2 here, as Windows has no DTLS 1.3.

Registry switches made by hardening tools are applied, and a suite they turn
off shows as disabled. The `SHA512` switch is shown but not applied.

A program can ask for less than SChannel allows. To prove what a service
offers, scan it over the network.

### Windows' cryptography

The report gives the versions of Windows' cryptography files and the
algorithms Windows offers programs (through CNG). This shows whether it has
ML-KEM and ML-DSA, as recent updates of Server 2025 and Windows 11 24H2 do.
SChannel uses them only if its groups name them and TLS 1.3 is on.

### .NET Framework

Programs built for .NET Framework 4.5.2 or older (4.6.2, before 4.8 is
installed) choose their own TLS version and never use TLS 1.3, where ML-KEM is.

| Found | Effect |
| --- | --- |
| `SystemDefaultTlsVersions` and `SchUseStrongCrypto` are 0, or .NET 3.5 is installed | Counts as *no* |
| Neither is set | Shown, not counted |
| An old program, and neither is 1 | Listed as staying below TLS 1.3 |
| A program whose `.config` turns both off | The same |

To fix it, set `SystemDefaultTlsVersions` to 1 for both. Newer .NET (formerly .NET Core) follows the machine's
settings.

### WinHTTP

Many installers, updaters and scripts use WinHTTP for HTTPS. If the registry
value `DefaultSecureProtocols` is set without TLS 1.3, those programs never
use ML-KEM, and the answer is *no*.

### Installed programs

The report lists installed programs that bring their own cryptography, such as
browsers, Java, Python and PuTTY, with version and publisher. Programs
installed for one user are seen only if that user is logged on or has a
program running.

## Programs with their own cryptography

The disk search looks for software that does not use the system's libraries:

| Looked for | Notes |
| --- | --- |
| Bundled libraries | OpenSSL, LibreSSL, AWS-LC, GnuTLS, wolfSSL, Mbed TLS |
| OpenSSL, LibreSSL or AWS-LC built into programs | Node.js, Python's `cryptography` package and others |
| Rust programs (rustls) | Ready depends on how it was built. |
| Chrome, Edge, Envoy and Electron apps | BoringSSL |
| Erlang's TLS (RabbitMQ, CouchDB) | Ready depends on its version and the OpenSSL it was built with. |
| SSH libraries | Paramiko, AsyncSSH, ssh2, Net::SSH, phpseclib, SSH.NET; Java's JSch, SSHJ and Apache MINA SSHD |
| Go programs | Version, whether they use TLS, and their TLS defaults |
| SSH programs | PuTTY, WinSCP, FileZilla, MobaXterm, Dropbear, Windows' `ssh.exe` |
| Java archives | Bouncy Castle, Conscrypt, Tink and others |

**Count an old bundled copy as a real problem.** An old Node.js has no ML-KEM
whatever the system's OpenSSL has. Python's `cryptography` copy is listed but
not counted, as Python's own TLS uses the system's OpenSSL.

**A new Go can keep old defaults, and `GODEBUG` can change them.** Docker built
with Go 1.24 had ML-KEM switched off and TLS 1.0 allowed;
`GODEBUG=tlsmlkem=1` turns it back on. `tlskex=pq` (Go 1.26.12, 1.27.5 and later) accepts
nothing classical. Run as root, Hordwise reads only
[Go's own settings](machine-scans.md#settings-given-to-running-programs) from a running Go program's environment. A Go program is compliant if it offers ML-KEM.

The search for code built into programs is slow, as it reads every
program over 1 MB.

## Limits

- **Other software with its own TLS or SSH may be missed.** The scan judges the
  software listed on this page. Most programs leave TLS to one of these or to Windows; a few do not. To find out,
  [scan the server over the network](service-scans.md), or use
  [listening mode](listening.md) for a client.
- **Settings a program sets for itself are not seen:** Java's `-D` options,
  groups chosen in code, or .NET's `ServicePointManager.SecurityProtocol`.
- **Some built-in cryptography is missed:** Rust programs built without source
  paths, and OpenSSL built without its version text.
- **Packed programs hide their contents,** such as KiTTY's main program.
- **A renamed (shaded) library** in a Java archive is found only if it keeps
  its original package path.
- **A Java archive with far more packed inside it than its own size** is read
  only in part, and counted under **Not readable** in WHAT WAS SEARCHED. Hordwise
  unpacks at most 16 times an archive's size (plus 4 MB) from it, so that a
  file made to unpack to gigabytes cannot hold up the scan.
- **Windows users who are not logged on** are not looked at.
- **macOS libraries** are not read.
- **FIPS mode inside a container** is the host machine's setting.

## Reference

### Libraries looked for on the system

| System | Folders searched |
| --- | --- |
| Linux | `/etc/ld.so.conf` folders, `/lib`, `/usr/lib` and their variants |
| FreeBSD | `/lib`, `/usr/lib`, `/usr/local/lib` |
| Windows | `System32`, `SysWOW64` and the folders on `PATH` |

A version that cannot be trusted is shown as *not known*.

### Packages

| System | Asked | Example |
| --- | --- | --- |
| RHEL family | `rpm` | `openssl-libs 1:3.5.9-1.el9_9` |
| Debian, Ubuntu | `dpkg` | `libssl3t64 3.5.10-1~deb13u1` |
| Alpine | `apk` | `libcrypto3 3.5.10-r0` |
| Arch Linux | `pacman` | `openssl 4.1.1-1` |
| FreeBSD | `pkg` | Ports only; the base system is not packaged. |
| Windows | Registry | Installed programs only |

Other cryptography packages are listed in the JSON report and the CBOM, and
are not judged on their own.

### Policy rules

The built-in policy also judges GnuTLS, NSS, Libgcrypt and libssh by version,
and Mbed TLS by whether it has ML-KEM or ML-DSA. Nettle and liboqs are listed
but not judged. Change any of this in the `machine` section of a
[policy file](policies.md).

## Next

- [Scan this machine](machine-scans.md): run the scan and read the summary.
- [SSH](machine-ssh.md): the SSH server, client and keys.
- [Services](machine-services.md): check what your servers really accept.
