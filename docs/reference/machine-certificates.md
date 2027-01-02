# Certificates and keys on a machine

What `hordwise host` finds of the certificates and keys that prove who a machine, person or publisher is, how it
judges them, and what it does not look at.

## Contents

- [What is found](#what-is-found)
- [Reading the results](#reading-the-results)
- [Machine certificates](#machine-certificates)
- [Certificate and key files](#certificate-and-key-files)
- [Trusted certificate authorities](#trusted-certificate-authorities)
- [Keys that protect updates and startup](#keys-that-protect-updates-and-startup)
- [Limits](#limits)
- [Reference](#reference)
- [Next](#next)

## What is found

| Report section | What it lists |
| --- | --- |
| Machine certificates | Certificates this machine presents to others. |
| Certificate files, private key files | Every other one on the disks. |
| [Encryption keys](machine-encryption-keys.md) | GnuPG, age, SOPS, hiera-eyaml, Windows and backup keys. |
| Windows certificate stores | The other Windows stores. |
| Trust stores | The certificate authorities the machine trusts. |
| Package-signing keys | Keys that can sign software you install. |
| Image-signing keys | Keys that can sign container images you run. |
| Secure Boot | Keys that decide what may start the machine. |
| Kernel module signing | Keys that can sign Linux drivers. |

**Private keys are never shown or saved.** For machine certificates, Hordwise
does not open the key file at all. For the list of key files, it reads only
enough to tell the kind of key, never the secret part.

## Reading the results

A certificate has a **key** and a **signature**, made by the authority that
issued it. They are judged separately, as they can differ: an RSA key can have
a post-quantum signature.

The certificates above it, up to the **root** (the authority you trust
directly), are judged too.

| Answer | Meaning |
| --- | --- |
| Ready | The key, signature and every issuer's are post-quantum (ML-DSA or SLH-DSA, two standard post-quantum signature methods). |
| Partly | Some are. |
| Not ready | None are. |
| Unknown | A method is not recognised. |

A root's signature on itself does not count. If an issuer cannot be found, the
chain is marked incomplete and the answer is at best *partly*. An expired
certificate is listed and not judged, unless it [encrypts](machine-encryption-keys.md#certificates-elsewhere).

This answer does not change the TLS, SSH or disk answers. It is part of **Authentication** in the summary, where
*Classical* is [normal today](../start/results.md#authentication).

## Machine certificates

These are the ones others see: a web server's, Remote Desktop's or a client
certificate. Each shows:

- its subject, issuer, dates and uses;
- its key and signature, and whether they are post-quantum;
- where its private key is;
- the services that use it, the settings file that names it, and whether each
  was running;
- the certificate authorities above it.

### Where they are found

| System | Looked in |
| --- | --- |
| Linux, FreeBSD | The usual certificate folders, Let's Encrypt, and files named in services' settings |
| Windows | The Personal, Web Hosting and Remote Desktop stores of the machine |

Certificates of authorities are not listed here, as the trust stores cover
them. One is listed if its private key is kept next to it, because many
self-signed server certificates are marked as authorities.

A service that is set up but stopped shows as *not running*. A settings file
that names a certificate or key file that does not exist is reported as a
problem.

### Where the private key is

| System | What you are told |
| --- | --- |
| Windows | None on this machine, software store, TPM (security chip), smart card or other |
| Linux, FreeBSD | The path of the key file, or that the key is in the same file as the certificate |

### Containers and Kubernetes

As root on Linux, a whole-machine scan also reads the certificates of services
in **running** containers, as each container sees its own files.

Stopped containers and images are not read this way. The chain is followed through
the machine's trust store, not the container's.

On a Kubernetes node, the cluster's own certificates are read too. Those
written inside kubeconfig files are not.

## Certificate and key files

The disk search also lists certificates and private keys kept in files
anywhere, including home folders. Each is marked as a user's or the machine's.
These do not change the machine's certificate answer.

| Kind | Files read |
| --- | --- |
| Certificates | `.pem`, `.crt`, `.cer`, `.cert`, `.der`, up to 1 MB, and lists of them in `.p7b` and `.p7c` |
| Keystores | `.p12`, `.pfx`, `.jks`, `.jceks`, `.keystore`, `.truststore`; `.bcfks` is always encrypted |
| Private keys | `.key`, `.p8`, `.pk8`, `.ppk`, SSH `id_*`, and `.pem` or `.der` holding a key |

**Hordwise never guesses a password.** A keystore whose certificates are
encrypted is listed as not read. The one exception is a password found in a
[Java server's own settings](machine-services.md), used for that server's
keystore.

A damaged certificate or keystore is listed as not read too, with the reason. What
could be read is listed.

For a key you see its kind, its size or curve, and whether a password protects
it. For an encrypted PKCS #8 file, only that it is encrypted can be told. SSH
servers' host keys appear with [the SSH server](machine-ssh.md).

### Left out

The report counts these above the list, with the reason:

- files in test, example and documentation folders;
- files in language package folders, such as `node_modules`;
- files inside container images;
- lists of authorities (more than 20 certificates in a file);
- copies of certificates shown elsewhere, including authorities you have
  refused;
- on SUSE and macOS, certificates that came with the system for other uses than
  TLS, such as e-mail.

A certificate that could not be read is listed once, with the number of identical copies.

### Other Windows stores

On Windows, the report also covers every other machine store, such as
Intermediate Certification Authorities and Trusted Publishers. It includes
stores set by group policy or published in Active Directory, and each
service's own.

## Trusted certificate authorities

A **trust store** is the list of root authorities that software accepts. A
machine often has several, and they can disagree.

| Store | Where it comes from |
| --- | --- |
| The system's | The operating system, and any roots you added. macOS has two: its own, and one for `curl` and `openssl` |
| OpenSSL's | Each OpenSSL's default list |
| Java's | Each Java's `cacerts` or `jssecacerts` |
| Application lists | Files such as Python's `certifi` |
| Built into programs | Node.js, Chromium and Electron apps, some Go programs, RubyGems |

The text report has one table of the stores, then lists only what needs your
attention:

| Listed | Why |
| --- | --- |
| Non-compliant roots | Weak even today, such as RSA 1024 bits |
| Locally added roots | Your own authorities, and which stores have them |
| Disabled roots | Authorities that somebody turned off, only counted |

The JSON report lists every root.

### Authorities that containers trust

A program in a container trusts the container's own list, whatever the machine's is. An
authority that you removed from the machine can still be trusted in an old image.

The table **In images and containers** shows how many roots each image and container trusts.
Those with the same list share a row. Expired roots are only counted. Authorities that somebody
added are listed with your machine's own:

| Added how | Where it is noticed |
| --- | --- |
| In the folder meant for it, such as `/usr/local/share/ca-certificates` | Images and containers |
| Written straight into the list | Containers only |
| In a list mounted over the container's own | Containers only |

On Linux, as root, Hordwise reads a running container's list as the container sees it.

Some programs carry a list of their own, and take no notice of the container's. These have a
row that names the program:

- Python's `certifi` package, and the copy inside `pip`
- Node.js
- a file with a usual name for such a list, such as `cacert.pem` or `roots.pem`

A Java's own list (`cacerts`) is in the first table, with the machine's.

### What to look for

- **Not in system store.** A Java or application list with roots the system
  lacks may be an old copy. It will not receive post-quantum roots when the
  system does.
- **Not in a Java list.** Java trusts only its own. A Java installed by hand or
  bundled with a program does not learn of your added root. Import it with
  `keytool`.
- **Added but not switched on.** A note says so if you have not run
  `update-ca-trust`, `update-ca-certificates` or `certctl rehash`.

Every public root today uses a classical key, which a quantum computer could
break, and only the CA can replace it.

- **The standard policy** accepts these keys for now, as there are no
  post-quantum roots to move to yet.
- **The strict policy** marks each one *non-compliant*, with the reason
  *quantum-vulnerable root key*. This tells it apart from a key that you can change.

A machine trusts well over a hundred roots. Under the strict policy, the
findings therefore count the ones that come with the system in a single line. A root that
you or your organisation added has a line of its own, since that one you can
replace. Root certificates found in files, or in Windows certificate stores, are
counted in one finding each in the same way, and their tables list every one.

You can change any of this with a
[rule for root authorities](policies.md#rules-for-one-use).

On Windows, the report also shows what each root is trusted for, any limits
Microsoft has set on it, and whether an administrator switched off its every
purpose. Refused roots are counted.

## Keys that protect updates and startup

Whoever holds one of these keys could run their own software on the machine,
and the keys last for years. They are among the first a quantum computer would
be used against.

Both built-in policies judge them in the same way, although only the publisher
can replace the key:

| Key | Verdict |
| --- | --- |
| Post-quantum | Compliant |
| RSA of 2048 bits or more, elliptic curves | Non-compliant |
| Smaller or older (RSA 1024, DSA) | Non-compliant |

### Package-signing keys

| Package manager | Keys read |
| --- | --- |
| apt | Those each repository names, and the global keyrings |
| rpm | Imported keys, and key files the enabled repositories name |
| pkg (FreeBSD) | Each enabled repository's trusted keys |
| apk (Alpine) | The files in `/etc/apk/keys` and `/lib/apk/keys` |
| pacman (Arch Linux) | The keys in its keyring that GnuPG marks as valid |
| Flatpak | Each remote's keys, for programs of all users and of single ones |
| OSTree (Fedora Silverblue and similar) | Each remote's keys |

Keys named by web address are not fetched, and signatures are not verified.
Expired and revoked keys are listed and not assessed.

Hordwise marks every other key *non-compliant*, as it is classical. The findings count them in
one line for each package manager, and the table lists each key.

The kind of key of FreeBSD's own repositories cannot be told, as they keep
only its fingerprint.

Repositories whose packages are **accepted without a signature** are listed below the
keys. Anyone who can change such a repository could have the machine install altered
software:

| Package manager | Setting that turns the check off |
| --- | --- |
| apt | `trusted=yes` (`Trusted: yes` in a `.sources` file) |
| rpm | `gpgcheck=0`, unless `repo_gpgcheck=1` has the list of packages checked |
| pkg (FreeBSD) | No `signature_type`, or `none` |
| apk (Alpine) | `allow-untrusted` in `/etc/apk/config` |
| pacman (Arch Linux) | `SigLevel` with `Never` or `Optional` |
| Flatpak, OSTree | `gpg-verify=false` (added with `--no-gpg-verify`) |

If a repository's address holds a user name, a password or a key, the report leaves it out.

### Image-signing keys

Podman, Skopeo and Buildah share a file, `policy.json`, that says which container
images they accept and who must have signed them. They use the first of these that
exists, and Hordwise does the same:

| File | Whose it is |
| --- | --- |
| `~/.config/containers/policy.json` | The user's own |
| `/etc/containers/policy.json` | The administrator's |
| `/usr/share/containers/policy.json` | The distribution's |

On FreeBSD, the last two are in `/usr/local/etc/containers` and
`/usr/local/share/containers`. Users' own files are listed beside the machine's.

| Used for | What the key does |
| --- | --- |
| Image signatures | Signs the images, with Sigstore or OpenPGP. |
| Log of signatures | Signs Rekor, Sigstore's public record of signatures. |
| Certificate authority | Issues the certificates that images are signed with. |
| Certificate authority, Fulcio | The same for Sigstore: its certificates last minutes. |

Expired keys are not assessed, except Fulcio's: what it signed in time is still accepted.

The report also says what happens to images from **every other registry**.
Accepting them unchecked is common, and not reported as a fault.

Hordwise does not follow `CONTAINERS_POLICY_JSON`, `XDG_CONFIG_HOME`, a program's own
option or CRI-O's settings, and does not read Docker's.

### Secure Boot

On Linux and Windows the report shows whether Secure Boot is on, off or in
setup mode (in which any program can add keys), and the keys the firmware
trusts.

A certificate past its end date still works in firmware, and is marked
*(expired)*. **Microsoft's 2011 certificates passed their end dates in 2026.**
The report notes if you trust them without the 2023 replacements, as newly
signed boot software will not then start.

On Windows this needs administrator rights. On FreeBSD the keys are not read.

### Kernel module signing

On Linux, the report says whether drivers must be signed to load:

| Shown | Meaning |
| --- | --- |
| Required | An unsigned driver is refused. |
| Checked, but a module without one can still load | An unsigned driver loads, and the kernel is marked *tainted*. |
| Not checked | No check is made. |

As root, you also see the keys the kernel trusts, each once with its keyrings. An RSA key is judged as RSA
alone, as its size is not given.

## Limits

- **Private keys on Linux and FreeBSD are matched by name.** Only
  a certificate file's RSA key is found elsewhere.
- **Issuers of certificate files are not looked for**, only those of machine
  certificates.
- **Of users' Windows stores**, only [encryption keys](machine-encryption-keys.md) are read.
- **A settings line with a variable in it**, such as `$host`, is skipped.
- **Parts of Apache's and ProFTPD's settings that are switched off** (`<IfDefine TLS>`) are
  left out. Hordwise looks for the name in the settings, and in the options that the
  distribution starts the server with (AlmaLinux, Red Hat, Debian and Ubuntu, and Apache on SUSE, with systemd). If it
  cannot tell, as in most containers, the part counts. It does not see a `-D` option that
  was typed by hand. Exim's `.ifdef` parts are treated the same, except that a name found
  nowhere in the settings counts as not defined.

  A part for a module (`<IfModule mod_ssl.c>`) is left out if the server does not have that
  module: no `LoadModule` line before the part loads it, and it is not built into the
  program. On SUSE, the modules are those in `/etc/sysconfig/apache2`. If Hordwise could not read all the settings or the program, the part counts.
- **A few very old Windows certificates** cannot be read, and are listed as such.

## Reference

### Services whose settings are read for certificates

Hordwise reads the settings of nginx, Apache, Postfix, Dovecot, HAProxy, OpenVPN,
PostgreSQL, MariaDB, MySQL, Exim, OpenLDAP, Prosody, ejabberd, Cockpit, coturn, Mosquitto,
vsftpd, ProFTPD, Samba, Squid, stunnel, lighttpd, Redis, Valkey, MongoDB,
RabbitMQ, Caddy, Traefik, Envoy, AnyDesk, NoMachine and Proxmox. For Caddy, that includes certificates it requests. A short name in the settings
of Caddy, Traefik or Envoy starts from the folder the program was started in, and is followed
only while the program runs. On Windows, it reads
those of Remote Desktop, Citrix, IIS (web and FTP sites) and others that use HTTP.sys,
the web server inside Windows, such as RD Gateway. It reads the RADIUS server's too. Only an administrator can read those and
the FTP sites'. Where several IIS servers share their settings, Hordwise says so, but does not read them.

Certificates that a machine or its users log in with are found too:

| Used for | Read from |
| --- | --- |
| 802.1X, to join a wired or wireless network | The connections of NetworkManager, and `/etc/wpa_supplicant/*.conf` |
| Kerberos logins with a certificate (PKINIT) | `krb5.conf` and the server's `kdc.conf` |

The report does not say whether the Kerberos client is running, as it is whoever logs in.
Certificates on smart cards, and those named by a folder, are not found.

### Folders

| What | Folders |
| --- | --- |
| Certificates | `/etc/pki/tls/certs`, `/etc/ssl/certs`, `/usr/local/etc/ssl` |
| Let's Encrypt | `/etc/letsencrypt/live`, `/usr/local/etc/letsencrypt/live` |
| Kubernetes | `/etc/kubernetes/pki`, `/var/lib/kubelet/pki`, k3s, RKE2 and MicroK8s |

### In JSON and the CBOM

The JSON names are `certificate_files`, `key_files`, `store_certificates`,
`software_signing_keys`, `secure_boot` and `kernel_keys`. See
[The CBOM](cbom.md) for how a machine appears there.

## Next

- [Scan this machine](machine-scans.md): run the scan and read the summary.
- [VPN and disks](machine-vpn-disk.md): tunnels, disk encryption and the TPM.
- [Security policies](policies.md): choose or write the standard to judge by.
