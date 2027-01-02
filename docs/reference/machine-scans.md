# Scanning this machine

Everything about running `hordwise host`: what it searches, what counts as in use, and what it cannot see.
If this is your first machine scan, start with [Scan your machines](../guides/scan-machines.md).

It runs on Linux, Windows and FreeBSD, and partly on [macOS](#limits). It changes no software or settings: it
writes only its results file and any report you save, and may [mount a stopped container's
storage](#containers) read-only while it searches. It makes no network connections unless you ask for them with
[`--probe-services`](machine-services.md).

## Contents

- [The other machine pages](#the-other-machine-pages)
- [Run it as administrator](#run-it-as-administrator)
- [Progress messages](#progress-messages)
- [Several machines](#several-machines)
- [Choose what is searched](#choose-what-is-searched)
- [Containers](#containers)
- [Reading the results](#reading-the-results)
- [What is in use](#what-is-in-use)
- [Limits](#limits)
- [See what is running on Windows](#see-what-is-running-on-windows)
- [Settings given to running programs](#settings-given-to-running-programs)
- [Reference](#reference)
- [Next](#next)

## The other machine pages

This page covers running the scan. Six more explain what it finds:

| Section of the report | Read |
| --- | --- |
| TLS and SSH software, Java, Windows' own TLS | [TLS libraries, Java and Windows](machine-software.md) |
| SSH server, client and the keys that can log in | [SSH](machine-ssh.md) |
| Services' settings, and listening services | [Services](machine-services.md) |
| Certificates, trusted authorities and signing keys | [Certificates and keys](machine-certificates.md) |
| VPN, file sharing (SMB), disk encryption and the security chip (TPM) | [VPN, file sharing and disks](machine-vpn-disk.md) |
| Remote Desktop, Windows' RADIUS server, RustDesk and AnyDesk | [Remote Desktop, RADIUS, RustDesk and AnyDesk](machine-remote-access.md) |

## Run it as administrator

The scan works without root or administrator rights, but sees less:

| Without administrator rights | What the report shows |
| --- | --- |
| Not every running program is seen. | Everything found counts, used or not. |
| Some settings and users' files cannot be read. | The report says which. |
| Linux cannot list closed encrypted disks. | The disk answer is *unknown*. |
| VPN settings are usually closed to you. | The VPN answer is *unknown*. |

If `sudo` or `doas` creates the results file, it belongs to you, and you can read
it without them. Only you and root can.

## Progress messages

While it works, Hordwise shows which part of the scan it has reached, how long that part has taken and,
during the disk search, how many files it has looked at:

```text
Scanning this machine. This can take several minutes.
  Reading libraries and settings...
  Searching the disks... 376624 files, 1m10s
```

These lines go to the error output, and `>` and `|` still receive only your results. Where the error output is
not a screen, as in most scripts and scheduled jobs, Hordwise leaves them out.

## Several machines

Give each machine [its own results file](../guides/scan-machines.md#scan-many-machines), as two machines
writing to one file at the same time can damage lines in it.

Use `--site NAME` to say which network a machine is on. Cloned virtual machines can share a machine ID: give
each its own name with `--machine NAME`.

## Choose what is searched

Besides the system's own folders, the scan searches every local disk for
software that brings its own cryptography.

| What you want to do | Use |
| --- | --- |
| Leave folders out, such as a file server's storage. | `--skip-path /srv/share,/var/lib/mysql` |
| Search only certain folders. | `--search-path /opt,/srv` |
| Search caches too. | `--include-caches` |

On Windows, quote the list: `--skip-path "D:\Shares,E:\Data"`.

**What you leave out is not covered by the answers.** The report lists it, and
notes any folder you named that does not exist. If you give both options,
`--skip-path` wins.

These are left out without being asked:

- **Caches**, such as `.cache` folders, Go's module cache and temporary
  folders.
- **Folders that are not on a local disk**, such as `/proc`, network shares,
  folders shared into a virtual machine, and removable drives.
- **Older copies of the system**: snapshots (`.snapshots`, `.zfs`, Timeshift's)
  and `C:\Windows.old`. Name one with `--search-path` to search it.
- **Windows updates that were downloaded**, in `C:\Windows\SoftwareDistribution\Download`. What is installed
  from them is searched.
- **Symbolic links**, which are not followed.

On Windows, a settings file can name a file on another computer. Hordwise does not open it, as Windows
could sign in to that computer as you. To search a network share, name it with `--search-path`.

## Containers

Docker, Podman, containerd (used by Kubernetes) and Incus files are searched
and labelled with their image or container. Each image also has its own
answer. Storage moved by a setting, a link or `dockerd --data-root` is found too. *None found* means that no TLS or SSH software was recognised.

An image is judged by the files a container made from it would see. A copy that
a later step of the image's build deleted or replaced does not count. Its `openssl.cnf` counts
too, if it leaves every connection without ML-KEM or TLS 1.3.

An image of the Red Hat family also has a crypto policy of its own, whatever the
machine's is. RHEL 9's and AlmaLinux 9's images are not ready, as their OpenSSL knows
ML-KEM but their policy does not allow it. Images that share a library
can have different policies. Each image's answer goes by its own, and in the machine's
table a policy that rules ML-KEM out has its own row.

A policy that was changed in a container is read too, whether the container is running or
stopped. On Linux, as root, Hordwise reads the policy each running container
sees: Podman replaces it on a machine in FIPS mode.

[OpenSSH in images and containers](machine-ssh.md#images-and-containers) is judged by its
settings there, and the report lists the
[authorities each container trusts](machine-certificates.md#authorities-that-containers-trust).

As administrator, Hordwise also reads running containers'
[certificates](machine-certificates.md), and with `--probe-services` connects to
their [services](machine-services.md).

On Linux it also reads the
[settings](#settings-given-to-running-programs) that Go and Java programs, Traefik
and programs that use OpenSSL were given in running containers. A file that a setting
names is the container's own. Several containers can run one image with different
settings. A Go program or a Java is then given the weaker answer, and the report names the
containers that cause it.

| Incus, by state and storage | What happens |
| --- | --- |
| Running, or stopped on `dir` or `btrfs` storage | Searched where it is. |
| Stopped, on ZFS storage | Mounted read-only, searched, unmounted (whole-machine scans as root; the next scan removes mounts left by one that was killed). |
| Stopped on LVM storage, and virtual machines | Not seen. |
| Files the machine cannot reach (some installs) | Listed under problems. |

To judge a virtual machine or container as a whole system, run Hordwise
inside it.

## Reading the results

### The answers

[Understand the results](../start/results.md) explains the three answers. For a machine they count its
programs, as there are many.

| Key establishment | Meaning |
| --- | --- |
| PQ in all software | All TLS (web and similar), SSH and VPN software supports post-quantum key establishment, and is set up to use it. |
| PQ in some software | Some does. |
| No PQ | None does. |
| None found | No such software. |

Brackets show the answer for each kind, as in *TLS partly ready, SSH ready, no VPN found*.

**Authentication** covers the machine's own certificates and
[its SSH servers' keys](machine-ssh.md#does-a-key-change-the-answer): *PQ*, *PQ in some*, *Classical*,
*None found* or *Unknown*.

**PQ readiness** is *Ready* when all the software is ready, and your [security policy](policies.md) accepts the
certificates and SSH keys. It means able to use post-quantum, not that classical is refused.

### The full report

There is a section for each kind of finding. Each starts with a sentence saying what it covers, and has the
verdicts of your policy beside each finding.

The report starts with the machine's name and ID, operating system,
addresses, and whether FIPS mode (a US government security setting) is on.

## What is in use

A library on a disk is not always a library in use. The scan looks at the
programs running at the time, and at which of them accept connections from
other machines:

| The report says | It means |
| --- | --- |
| Program names, *listening on ...* | A program other machines can reach is using it. |
| Program names with ports in brackets, such as nginx (80, 443) | The same, in the web page: each program shows the ports it listens on (results saved by older versions give the ports of all the programs together). |
| Program names | Running programs are using it. |
| No running program uses it, but installed software links to it: ... | Nothing is using it now, but the software named is built to load it. |
| No running program uses it, and no installed software was found that links to it | Nothing found uses it. |
| No running program uses it, but installed software may link to it, as the disk was not fully searched | The search was limited to some folders. |
| No running program was seen using it; ... | The same, but the scan could not see every program (it was not run as root). |
| Not running, but set to start; or not set to start | The same, for [an SSH server](machine-ssh.md#is-the-server-in-use). It still counts. |
| Not running, or not seen running | The same, for a program or a setting rather than a library. |

When you run as administrator, software that nothing runs or needs does not
count towards the TLS or SSH answer. An old library on the disk then does not
turn a ready machine into *partly*.

A library that a program on the disk needs still counts, as that program can
start at any time. SSH server settings and .NET always count.

On Linux, a library updated while programs still use the old copy is listed
with the programs to **restart**, and judged too.

### Unused may not mean unused

Running programs show what Hordwise saw happening. *Installed software that
does* is different: Hordwise works it out from the files on the disk, without
running anything.

That can go wrong for an application that brings its own libraries and loads
them in its own way. Its copy may look unused when it is not, or Hordwise may
credit the system's copy instead. A copy that looks unused does not count
towards the answer, and a machine can then look more ready than it is.

**Do not delete or ignore a library only because nothing appears to use it.** To
check, start the application and scan again: the report then shows what it has
loaded.

## Limits

- **It is a snapshot.** A nightly job may not be running when you scan.
- **Some use is not seen:** libraries a program opens by name while running,
  and programs with their cryptography built in.
- **The part WHAT IS IN USE does not look at programs in containers.** Files in
  container images always count.
- **Stopped containers and virtual machines are only partly covered.** See
  [containers](#containers).
- **On macOS, libraries, packages and running programs are not read.** The TLS
  that macOS brings is judged by the version of macOS: Mac apps offer
  post-quantum key establishment from macOS 26, and its `curl` and `openssl` do not.
  Certificates in the keychain are not read either.
- **A large machine may scan more slowly.** A scan asks Go, the language
  Hordwise is written in, to keep its memory under 256 MiB. It can use more
  when it needs to, but then spends more time freeing memory. To raise the
  figure, set `GOMEMLIMIT`, for example `GOMEMLIMIT=1GiB hordwise host`.

## See what is running on Windows

Hordwise looks at the running programs to tell which software is in use.
Windows shows an administrator the system's own programs only if the **debug
privilege** is switched on. That depends on how you start Hordwise:

| Started from | Debug privilege |
| --- | --- |
| PowerShell, run as administrator | On |
| Command Prompt, run as administrator | Usually off |
| SSH, as an administrator | Usually on |
| A scheduled task that runs Hordwise itself | Usually off |

When it is off, the report says how many processes it could not read, and
counts all the software it found. To switch the privilege on for the scan:

```bat
hordwise host --debug-privilege
```

You need to run as administrator. Started from PowerShell, Hordwise has it already. Security software may take note of a program
that switches this privilege on, which is why Hordwise waits for you to ask.

## Settings given to running programs

A program can be started with settings that override the files on disk.
Hordwise reads these:

| Software | Setting |
| --- | --- |
| Go programs | `GODEBUG`; `GOLANG_FIPS` and `GOFIPS` for Red Hat's and Microsoft's Go |
| Java | `-Djdk.tls.namedGroups`, `-Djdk.tls.client.protocols`, `-Djdk.tls.server.protocols` and `-Djava.security.properties` |
| Programs that use OpenSSL | `OPENSSL_CONF`, `OPENSSL_CONF_INCLUDE`, `OPENSSL_MODULES` |
| Programs that use GnuTLS | `GNUTLS_SYSTEM_PRIORITY_FILE` |
| NetBird | `NB_ENABLE_PQ_MLKEM` |
| Node.js | `--tls-max-v1.2`, `--openssl-config` and `--openssl-shared-config`, also in `NODE_OPTIONS` |
| Traefik | `--configFile`; `--providers.file.directory` and `--providers.file.filename`, or their `TRAEFIK_` variables; `--serversTransport` options about TLS; `XDG_CONFIG_HOME` and `HOME`, to find its settings file |
| nginx, Apache, HAProxy, Envoy, Caddy, Mosquitto and the OpenSSH server | The settings files named by `nginx -c`, `httpd -f`, `haproxy -f`, `envoy -c`, `caddy --config`, `mosquitto -c` and `sshd -f`; `XDG_CONFIG_HOME` and `HOME`, for `caddy --resume` |
| Redis, Valkey and stunnel | The settings file, as in `redis-server FILE` |
| PostgreSQL, MySQL, MariaDB, Redis, Valkey, Envoy and the OpenSSH server | TLS or SSH options, such as `postgres -c` and `sshd -o` |
| Apache and Exim | The names defined with `-D` |

Running containers are covered too, except for NetBird. Nothing else is kept. Reading other users'
programs needs root or administrator. Programs that are not running are left out, as are Java's
`@options.txt` files.

An OpenSSL configuration file (`openssl.cnf`, or one named by `OPENSSL_CONF`)
that leaves every connection without ML-KEM or TLS 1.3 (`Groups`, `MaxProtocol`
or `Protocol`) counts against the TLS answer. A program can still set its own.
For a container image or stopped container, Hordwise goes by the `OPENSSL_CONF` set in it.
Most builds of Node.js read only the part of such a file that `nodejs_conf` names, and
Hordwise judges them by that part.
Hordwise also reads the files it includes, such as those in Ubuntu's
`/etc/ssl/openssl.conf.d`, and names the one with the setting.

A file named by `GNUTLS_SYSTEM_PRIORITY_FILE` takes the place of GnuTLS's own. It counts
against the TLS answer if it does not ask for ML-KEM, or switches TLS 1.3 off.

## Reference

| Option | What it does |
| --- | --- |
| `--full` | Print the full report, not only the summary. |
| `--format FORMAT` | The report's format: `text`, `markdown`, `html`, `json` or `cbom` (a [CBOM](cbom.md), a standard list of your cryptography). Any but `text` prints the full report. |
| `--compact` | With `json` or `cbom`: no indentation. |
| `--save FILE` | The results file (default `hordwise.jsonl`). |
| `--no-save` | Save nothing. |
| `--site NAME` | The network the machine is on. |
| `--machine NAME` | The name to give the machine. |
| `--policy FILE` | Judge with your own policy. |
| `--probe-services` | Also connect to the [listening services](machine-services.md). |
| `--skip-path FOLDERS` | Do not search these. |
| `--search-path FOLDERS` | Search only these, not all disks. |
| `--include-caches` | Search caches too. |
| `--debug-privilege` | Windows: [see more of what is running](#see-what-is-running-on-windows). |

Results name this machine's users, paths and weak points. Store them with the
same care as other security records. Hordwise does not record passwords or
private keys.

## Next

- [Reports and results](reports.md): formats and the readiness report.
- [Services](machine-services.md): check what your servers really accept.
- [Security policies](policies.md): choose or write the standard to judge by.
