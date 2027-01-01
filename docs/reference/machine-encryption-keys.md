# Encryption keys on a machine

How `hordwise host` finds and judges the private keys of GnuPG, age and SOPS that open encrypted files
and messages. They are in the report under **Certificates and keys**, as **Encryption keys of users**.

**A classical key here is a risk today.** Somebody could copy an encrypted file now, and open it with a
future quantum computer. That is why it is *non-compliant*, unlike most keys that only sign.

## Reading the results

The list looks like this, with made-up users:

```text
KEY                         PROGRAM  BELONGS TO  USED FOR    POLICY COMPLIANCE
--------------------------  -------  ----------  ----------  ------------------------------------------
X25519                      GnuPG    user alice  Encryption  non-compliant (X25519: quantum-vulnerable)
ML-KEM-768+brainpoolP384r1  GnuPG    user alice  Encryption  compliant
RSA 3072 bits               GnuPG    user bob    Not known   non-compliant (quantum-vulnerable)
ML-KEM-768+X25519           SOPS     user bob    Encryption  compliant
```

| Key | What it means |
| --- | --- |
| X25519, ECDH, RSA, Elgamal | Classical. What it protects is at risk. GnuPG calls X25519 *Curve25519* or *cv25519*. |
| ML-KEM with a classical key | Post-quantum. Opening a file needs both parts. |

*Not known* under **USED FOR** means that Hordwise could not tell whether the key encrypts or only
signs. It is judged as if it encrypts.

These keys do not change the data at rest answer, which is about the machine's disks.

## What is read

The [disk search](machine-scans.md) finds the keys on every system, in any folder.

| Program | Files |
| --- | --- |
| GnuPG | Each `.key` file in a folder called `private-keys-v1.d`, which is in `~/.gnupg` or, on Windows, `%APPDATA%\gnupg`. |
| SOPS | `sops/age/keys.txt`, in the user's folder of settings. |
| Age | Files with a usual name: `key.txt`, `keys.txt`, `age.txt`, `age.key`, `age-key.txt`, `age-keys.txt`, `identity.txt`, `identities.txt`, `identities`, or one that ends in `.agekey`. |

- **No secrets.** Hordwise keeps only the kind of key. It stops reading a GnuPG key before the
  secret part, and drops the secret part of an age key as it passes over it.
- **No names or email addresses.** The report shows the user's folder and the file. To see which
  GnuPG key a file is, its owner can run `gpg --list-secret-keys --with-keygrip`: the file is named after the
  *keygrip*.
- **Only private keys.** The public keys of other people are not listed, and nor are keys that can
  only sign.

To read the keys of every user, run Hordwise as root or administrator.

## Reducing the risk

Start with what the key protects: who could have copied those files, and how long must they stay
secret?

1. **Make a post-quantum key.** From version 1.4, age makes one by default, and version 1.3
   does with `age-keygen -pq`. GnuPG can from version 2.5, if you ask for the `pqc` algorithm. Everyone who
   encrypts with the key needs a version that supports it.
2. **Encrypt the files again** with the new key.
3. **Keep the old key** for as long as you need the files that only it can open.

A new key does not protect copies that somebody already has. If such a file holds passwords or other
secrets, change those too.

## Limits

- **Encrypted files are not looked for**, only the keys that open them.
- **An age key in a file of another name** is not found.
- **RSA keys and NIST or Brainpool curves** can be *not known*. Hordwise reads what they are for from
  GnuPG's file of public keys, `pubring.kbx` or `pubring.gpg`. Newer versions of GnuPG can keep
  public keys in a database instead, which Hordwise does not read. A key that GnuPG holds
  for SSH or for S/MIME is *not known* too.
- **SSH keys**, which age and SOPS can also use, are under **Private key files** and judged as proof of
  identity.
- **Keys of age plugins**, such as those on a security key, are listed and not assessed.
- **Containers, and folders of tests and examples,** are left out.

## Next

- [Certificates and keys](machine-certificates.md): the keys that prove who somebody is.
- [VPN and disks](machine-vpn-disk.md): what else protects data on this machine.
