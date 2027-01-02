# Encryption keys on a machine

How `hordwise host` finds and judges the keys that open encrypted files, messages, backups, crash dumps and saved
secrets, or recover encrypted disks: those of GnuPG, age, SOPS, hiera-eyaml (Puppet), Windows, FreeBSD, macOS and some
backup programs. They are in the report under
**Certificates and keys**, as **Encryption keys**.

**A classical key here is a risk today.** Somebody could copy an encrypted file or backup now, and open it with a
future quantum computer. That is why it is *non-compliant*, unlike most keys that only sign.

## Contents

- [Reading the results](#reading-the-results)
- [What is read](#what-is-read)
- [Reducing the risk](#reducing-the-risk)
- [Limits](#limits)
- [Next](#next)

## Reading the results

The list looks like this, with made-up users:

```text
KEY                         PROGRAM  BELONGS TO  USED FOR    POLICY COMPLIANCE
--------------------------  -------  ----------  ----------  ------------------------------------------
X25519                      GnuPG    user alice  Encryption  non-compliant (X25519: quantum-vulnerable)
ML-KEM-768+brainpoolP384r1  GnuPG    user alice  Encryption  compliant
RSA 3072 bits               GnuPG    user bob    Not known   non-compliant (quantum-vulnerable)
ML-KEM-768+X25519           SOPS     user bob    Encryption  compliant
RSA 2048 bits               Bacula   machine     Backups     non-compliant (quantum-vulnerable)
```

| Key | What it means |
| --- | --- |
| X25519, ECDH, RSA, Elgamal | Classical. What it protects is at risk. GnuPG calls X25519 *Curve25519* or *cv25519*. |
| ML-KEM with a classical key | Post-quantum. Opening a file needs both parts. |

*Not known* under **USED FOR** means that Hordwise could not tell whether the key encrypts or only
signs. It is judged as if it encrypts. *Backups (master key)* means a second key that opens the backups too.

These keys do not change the data at rest answer, which is about the machine's disks.

## What is read

The [disk search](machine-scans.md) finds the keys, in any folder that it covers.

| Program | Files |
| --- | --- |
| GnuPG | Each `.key` file in a folder called `private-keys-v1.d`, which is in `~/.gnupg` or, on Windows, `%APPDATA%\gnupg`. |
| Windows | The certificates in each user's **Personal** store, which Windows keeps in files in `%APPDATA%\Microsoft\SystemCertificates\My`. |
| Windows DPAPI | The domain's public key and the users' master keys, in `%APPDATA%\Microsoft\Protect`. |
| SOPS | `sops/age/keys.txt`, in the user's folder of settings. |
| Age | Files with a usual name: `key.txt`, `keys.txt`, `age.txt`, `age.key`, `age-key.txt`, `.age-key.txt`, `age-keys.txt`, `pq-key.txt`, `identity.txt`, `identities.txt`, `identities`, or one that ends in `.agekey`. |

- **No secrets.** Hordwise keeps only the kind of key. It stops reading a GnuPG key before the
  secret part, and drops the secret part of an age key as it passes over it.
- **No names or email addresses.** Hordwise leaves out those in keys and certificates. The report shows the user's folder and the file. To see which
  GnuPG key a file is, its owner can run `gpg --list-secret-keys --with-keygrip`: the file is named after the
  *keygrip*.
- **Only private keys,** apart from those of backups, crash dumps, a Windows domain and FileVault. The public keys and certificates of other people are
  not listed, and nor are keys that can only sign.

### hiera-eyaml (Puppet)

hiera-eyaml keeps the passwords in Puppet's settings encrypted, which lets people store them in git. Anyone with a copy
of the repository could open them with a future quantum computer, as it accepts only RSA keys.

Hordwise finds its keys in two ways:

- **By their usual names:** `private_key.pkcs7.pem` and `public_key.pkcs7.pem`, in any folder.
- **By the settings that name them** (`pkcs7_private_key` and `pkcs7_public_key`), in a `hiera.yaml`,
  `/etc/eyaml/config.yaml` or `~/.eyaml/config.yaml`. Everything else in those files is dropped.

The public half is listed on its own where there is no private one, such as on an administrator's computer. It shows
that secrets are being encrypted for a classical key.

### Backup programs

These programs can encrypt backups with an RSA key. None of them accepts a post-quantum key yet.

| Program | Where Hordwise looks |
| --- | --- |
| Bacula and Bareos | The client's settings, `bacula-fd.conf` or `bareos-fd.conf`, and the files in `bareos-fd.d`. They name the key (`PKI Keypair`) and any master keys (`PKI Master Key`). |
| Proxmox Backup | The optional master key: `master-public.pem` and `master-private.pem`, and Proxmox VE's `/etc/pve/priv/storage/NAME.master.pem`. |
| Amanda | `backup-privkey.pem` and `backup-pubkey.pem`, which the script `amcrypt-ossl-asym` uses. |

- **A master key is listed even if only its public half is here,** because the backups can be opened with
  the private half, wherever that is.
- **Bacula's and Bareos's keys are left out if `PKI Encryption` is off,** as they then only sign.
- **Passwords are not read.** Bacula's and Bareos's settings contain some. Hordwise keeps only the settings about
  encryption, and drops everything else as it passes over it.
- **A copy of such a certificate** in another file is judged in the same way, under
  [certificate files](machine-certificates.md#certificate-and-key-files).

### Windows certificates

A certificate says what it is for. Hordwise lists those that open something:

| PROGRAM | What the key opens |
| --- | --- |
| Windows EFS | Files that the user encrypted with the Encrypting File System, as with **Encrypt contents to secure data** in a file's properties. |
| Windows email (S/MIME) | Encrypted email. A certificate that can only sign email is left out. |
| Windows document (CMS) | What was encrypted with PowerShell's `Protect-CmsMessage`. |
| Windows key recovery (Always Encrypted) | Encrypted columns of an SQL Server database. |
| Windows key recovery agent | The copies of users' private keys that a Windows certificate authority keeps. |
| Windows EFS recovery, BitLocker, BitLocker recovery | The files or disks that the certificate was set up for. |

Windows also copies the certificate of each user of EFS to the machine's **Trusted People** store. The
report shows that copy, with the name on it, under
[Windows certificate stores](machine-certificates.md#other-windows-stores). It is judged in the same way.

**Always Encrypted** keeps chosen columns of an SQL Server database encrypted. Its certificates are of two kinds.
Older ones have the purpose *key recovery*, and Microsoft's current examples make the same type as PowerShell
uses for documents. Hordwise finds both, but cannot tell which databases use them.

### Secrets that Windows saves

Windows saves passwords and private keys for its users, and encrypts them with the Data Protection API
(DPAPI). In a domain, they can be opened in two ways: with the user's password, or with **the domain's
key**, for when the password is lost. The report lists that key:

```text
KEY            PROGRAM        BELONGS TO   USED FOR                    POLICY COMPLIANCE
-------------  -------------  -----------  --------------------------  ------------------------------------
RSA 2048 bits  Windows DPAPI  domain CORP  Saved secrets (domain key)  non-compliant (quantum-vulnerable)
```

- **One key opens what every user of the domain has saved.** It is listed once, however many users have a copy
  of its public half. The private half is on the domain controllers.
- **What is at risk is a copy of a user's profile,** as in a backup or on a file server.
- **Hordwise does not read the secrets.** It reads the domain's public key, `BK-` and the name of the domain, and
  only the lengths and the key's identifier in each user's master key.
- **An earlier key of the domain** is listed too, if a master key still uses it.
- **Users of the machine itself,** who are not in a domain, have no such key.

### FreeBSD's crash dumps

When FreeBSD crashes, it can save a copy of the kernel's memory, which can have passwords and keys in it. If you
set up a public key with `dumpon`, the copy is encrypted, and only the private key opens it. FreeBSD 15.1 accepts
only an RSA key of 2048 bits or more.

Hordwise reads the key that the start-up settings name, such as those in `/etc/rc.conf`:

| Setting | Notes |
| --- | --- |
| `dumpon_flags="-k FILE"` | The usual way. |
| `dumppubkey="FILE"` | Deprecated, but FreeBSD 15.1 still reads it. |

- **A machine with crash dumps switched off** (`dumpdev="NO"`) has no such key in the report, and nor has one that
  does not encrypt them.
- **A key that somebody set by hand** with `dumpon`, and did not put in the settings, is not found.
- **Crash dumps are not looked for.** An old one could have been encrypted with an earlier key.

### FileVault's recovery keys on a Mac

An organisation can keep a way to open the encrypted disks of its Macs. There are two, and each depends on a key
of the organisation:

| USED FOR | File | What the key opens |
| --- | --- | --- |
| *Disk recovery* | `/var/db/FileVaultPRK.dat` | The Mac's own recovery key. macOS encrypts it with the organisation's certificate, and keeps the result for the management server to collect. |
| *Disk recovery (organisation key)* | `/Library/Keychains/FileVaultMaster.keychain` | The disk of every Mac that was set up with this one key. Apple no longer recommends it, and Macs with Apple silicon do not support it. |

- **What is at risk is a copy of the first file,** on the Mac or on the management server. Whoever can break the
  organisation's key then has the recovery key of that disk.
- **Hordwise does not read the encrypted recovery key.** It reads only the kind and size of the key that it is encrypted
  with, and keeps no name from the organisation's certificate.
- **The second file shows that the key was made or installed,** and not that this Mac's disk was set up with it.
- **Whether FileVault is on** is not in the report.

### Certificates elsewhere

Certificates with these purposes are judged as a risk today wherever Hordwise lists them: in other
Windows stores, in [certificate files](machine-certificates.md#certificate-and-key-files), and among the
[machine's own certificates](machine-certificates.md#machine-certificates). The machine's own can hold one
for PowerShell's encrypted event logs, for example.

- **An expired one counts too**, as its key still opens what was encrypted.
- **A server's certificate that also lists email** is judged as proof of identity, because nobody encrypts
  messages to a server.
- **One that only encrypts** does not count in the **Authentication** answer.
- **One that comes with macOS,** in `/System/Library`, is judged as proof of identity. macOS includes an old
  example for email, which nobody encrypts messages to.

### Permissions

To read the keys of every user, run Hordwise as root or administrator.

## Reducing the risk

Start with what the key protects: who could have copied those files, and how long must they stay
secret?

1. **Make a post-quantum key.** From version 1.4, age makes one by default, and version 1.3
   does with `age-keygen -pq`. GnuPG can from version 2.5, if you ask for the `pqc` algorithm. Everyone who
   encrypts with the key needs a version that supports it.
2. **Encrypt the files again** with the new key.
3. **Keep the old key** for as long as you need the files that only it can open.

For a file that Windows encrypted, `cipher /c FILE` lists the certificates that can open it.

For backups, no key is post-quantum yet. Limit who can copy the backups, and consider storing them on a disk or
service that encrypts them with AES as well.

hiera-eyaml has no post-quantum choice of its own yet. Limit who can read the repository that holds the encrypted
settings, and change passwords that have been in one that others could copy.

FreeBSD's crash dumps have no post-quantum choice yet. Limit who can copy them, and delete those in `/var/crash` that
you no longer need.

For Macs, remove an organisation key that you no longer need with `fdesetup removerecovery -institutional`. Ask the maker of your
management software when it will support post-quantum certificates, and limit who can read the recovery keys that it has collected.

Always Encrypted has no post-quantum choice yet, and nor has a certificate authority that keeps users' keys. Limit who can
copy the database or the authority's backups, and do not let the authority keep keys that you would never need to recover.

The key of a Windows domain cannot simply be replaced: [Microsoft has no supported
way](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-dpapi-backup-keys-on-ad-domain-controllers) to change it.
Limit who can copy users' profiles, and the backups that hold them.

A new key does not protect copies that somebody already has. If such a file holds passwords or other
secrets, change those too.

## Limits

- **Encrypted files are not looked for**, only the keys that open them.
- **An age key in a file of another name** is not found, and nor are the keys of Proxmox Backup or Amanda.
- **hiera-eyaml's keys in environment variables** are not read, and nor are settings that give a path by a variable or
  from the current folder.
- **Backup programs that use GnuPG,** such as Duplicity, have their keys under GnuPG. Those that use only a
  password, such as Restic and BorgBackup, have no such key.
- **RSA keys and NIST or Brainpool curves** can be *not known*. Hordwise reads what they are for from
  GnuPG's file of public keys, `pubring.kbx` or `pubring.gpg`. Newer versions of GnuPG can keep
  public keys in a database instead, which Hordwise does not read. A key that GnuPG holds
  for SSH or for S/MIME is *not known* too.
- **SSH keys**, which age and SOPS can also use, are under **Private key files** and judged as proof of
  identity.
- **Windows certificates that give no purpose**, or any purpose, are not listed here. Nor are users'
  certificates that only prove who they are.
- **Keys of age plugins**, such as those on a security key, are listed and not assessed.
- **Containers, and folders of tests and examples,** are left out.

## Next

- [Certificates and keys](machine-certificates.md): the keys that prove who somebody is.
- [VPN and disks](machine-vpn-disk.md): what else protects data on this machine.
