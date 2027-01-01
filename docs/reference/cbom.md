# The CBOM

How Hordwise writes what it found as a CBOM (Cryptography Bill of Materials), in the CycloneDX 1.7 format. To
make your first one, start with [Make an inventory](../guides/make-an-inventory.md).

## Contents

- [What it looks like](#what-it-looks-like)
- [One CBOM for everything](#one-cbom-for-everything)
- [Servers and clients](#servers-and-clients)
- [Machines](#machines)
- [Certificates and keys](#certificates-and-keys)
- [Where each thing was found](#where-each-thing-was-found)
- [Reading the results](#reading-the-results)
- [Limits](#limits)
- [Next](#next)

## What it looks like

The file is JSON, and `--compact` puts it on one line. Each algorithm, certificate, key and protocol is a
*component*. This is one algorithm, shortened:

```json
{
  "type": "cryptographic-asset",
  "name": "X25519MLKEM768",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": {
      "primitive": "kem",
      "nistQuantumSecurityLevel": 3,
      "classicalSecurityLevel": 192
    }
  }
}
```

A scan can print a CBOM of its own result, as in `hordwise example.com 443 --format cbom`.

## One CBOM for everything

Every scan is saved to a [results file](reports.md#the-results-file). Build one
CBOM from all of it:

```sh
hordwise report --format cbom > environment.cbom.json
```

It uses the **newest** result for each service, client and machine. Older ones
stay in the file as history.

| In the CBOM | What happens |
| --- | --- |
| Servers and clients | Each is a component. |
| Algorithms and certificates | Listed once, however many use them. |
| Dependencies | Link each server to its protocols and algorithms, and each certificate to its issuer. |
| Failed scans | Targets whose latest scan failed are listed, to show the gaps. |
| Which machine a service runs on | A `hordwise:runs-on` property, [where it can be told](reports.md#which-machine-a-service-runs-on). |
| Counts | The file's metadata says how many servers were linked to a machine, such as `2 of 5`. |
| Software on several machines | Listed once if it is the same everywhere. A copy that differs, such as OpenSSL built without ML-KEM, is a component of its own, named after its machine. |
| Private keys, Java settings and service settings | Always each machine's own, even at the same path. |

To build the CBOM of one [site](reports.md#machines-and-sites) (network) only:

```sh
hordwise report results.jsonl --site london --format cbom > london.cbom.json
```

### Private certificate authorities

A server's certificate chain often stops short of its root, the certificate at
the top that everything else is trusted through. This is usual with a company's
own authority. If your host scans found that root, the CBOM links the server's
certificate to it, and links each machine to the roots it shares with scanned
servers.

The match is by issuer name and key identifier. The signature is not checked,
and a property says so. A match means a machine would trust the server, not
that it connects to it.

## Servers and clients

Each protocol version a server accepts is a protocol component. It points at
the algorithms it uses.

A TLS cipher suite also points at its parts. You can then ask which servers
still use 3DES:

| Part | Example |
| --- | --- |
| Cipher | AES-128-GCM |
| Integrity check (MAC) | HMAC-SHA-1 |
| Key derivation | HKDF-SHA-256; TLS-PRF-MD5-SHA-1 in TLS 1.0 and 1.1 |
| Key establishment | RSA key transport, when the suite uses it |

Its `tlsGroups` and `tlsSignatureSchemes` name the key establishment groups and signature schemes that
can go with it.

### Connection features

For a TLS server, the [connection features](reports.md#connection-features) are
properties of the protocol component they were tested with, such as
`hordwise:extended-master-secret`, with `yes` or `no`. For a client in
listening mode, they say what it asked for: `offered` or `not offered`.

## Machines

A machine from `hordwise host` is a component of type `operating-system`. It
is kept once, by its machine ID and site, and a new scan replaces the old one.

| Found on the machine | In the CBOM |
| --- | --- |
| Library | `library`, with its package URL (`purl`, a standard package name). One package on many machines is one component. |
| Crypto policy (Linux's system-wide setting) | TLS and SSH protocol components. |
| Crypto policy of a container image or container | TLS protocol components for what OpenSSL may use there, shared by images with the same policy; a machine property for each image. |
| Java installation | `framework`, with its settings and checks as properties. |
| Go program | `application` |
| Library inside a Java archive | `library`, with its Maven package URL when known. |
| Windows TLS (SChannel) | Protocol components for each version, with the usable cipher suites. |
| Windows cryptography files | `library`; the CNG algorithm list is a property of `bcryptprimitives.dll`. |
| Installed Windows program with its own cryptography | `application` |
| Library that programs need | `hordwise:linked-by`, with the number and the first ten (JSON lists all). In a CBOM of everything, one for each machine, starting with its name. |

The crypto policy and SChannel point at the same algorithm components as a
network scan. You can compare what a machine allows with what its servers
offer.

### Services

| What | In the CBOM |
| --- | --- |
| A service whose [settings](machine-services.md#services-tls-settings) were read | `application`, such as `nginx`, with a `hordwise:tls-setting` property for each setting, its file and line |
| What a service accepted, with [`--probe-services`](machine-services.md#connect-to-the-services) | TLS protocol components, named by program and port: `TLS 1.3 (nginx on port 443)` |
| A port that was not checked | `hordwise:listening-port-not-checked`, with the reason, so that it is not mistaken for an empty port |

### SSH keys that can log in

| Property of the SSH server | What it holds |
| --- | --- |
| `hordwise:ssh-authorized-keys` | How many keys, for how many users, of which kinds. |
| `hordwise:ssh-weak-authorized-keys` | Each weak key: user, kind, how many and the file. |
| `hordwise:ssh-authorized-authority` | Each certificate authority trusted to let users in. |

### VPNs

An IPsec connection is an `ike` protocol component. It points at the key
establishment methods it names, and keeps its proposals as written. A WireGuard tunnel
points at X25519 and says how many of its peers have a preshared key.

### What can do post-quantum

Each library, Java and Go program with a post-quantum key establishment method has
CycloneDX's `provides` link to that algorithm, such as X25519MLKEM768. For
libssh the algorithms are `mlkem768x25519-sha256` and
`sntrup761x25519-sha512`, where sntrup761 is a post-quantum key establishment method that SSH uses.

`provides` says what the software *can* do. To see whether a setting stops it,
read the machine's `hordwise:fips-mode` and `hordwise:crypto-policy`
properties. For software in an image or a container, read
`hordwise:container-crypto-policy`.

## Certificates and keys

| What | In the CBOM | Property of the machine |
| --- | --- | --- |
| Machine certificate | Certificate, with its issuers | `hordwise:machine-certificate` |
| Private key of a machine certificate | `private-key`, linked to the certificate and its public key | `hordwise:machine-certificate` says where it is |
| Private key of a certificate in a file or a Windows store | `private-key`, linked to the certificate and its public key, if the key is known to be that certificate's | `hordwise:certificate-file` or `hordwise:store-certificate` says where it is |
| Certificate file | Certificate | `hordwise:certificate-file` |
| Private key file | `private-key` (kind and size) | `hordwise:key-file` |
| Encryption key of GnuPG, age, SOPS, hiera-eyaml, Windows, FreeBSD, macOS or a backup program | `private-key`, or `public-key` if only that half is there (kind and size) | None: a `hordwise:note` on the key says whose program it is, and its use |
| SSH host key | `public-key`, the same component as the key that a scan of the SSH service finds, and a `private-key` linked to it | None: the SSH server's protocol component points at the public key |
| Windows store | Certificate | `hordwise:store-certificate` |
| Trusted root | Certificate the machine depends on | `hordwise:trust-store`, `hordwise:trusted-root` |
| Package-signing and kernel keys | `public-key` | `hordwise:software-signing-key`, `hordwise:kernel-key` |
| Image-signing keys | `public-key`, or a certificate for an authority | `hordwise:image-signing-key`, `hordwise:image-signing-policy` |
| Secure Boot | Certificate | `hordwise:secure-boot-key` |

Hordwise never reads the secret part of a private key. It describes the key from
its public half. A `private-key` component points at that half, and not the other way
round, as several machines can share a certificate while each has a key file of its own.

A private key that Windows holds has no path. Its component says where the key is instead:
`hordwise:private-key-held-in` is `software key store`, `TPM`, `smart card` or
`other provider`, and `hordwise:private-key-provider` is the name of the provider.

Other properties are `hordwise:secure-boot` and
`hordwise:kernel-module-signing`. Every trusted root is included, so that you
can find the machines that still trust an authority. This adds a few hundred KB
to a machine's CBOM; an environment CBOM lists each root once.

### What each certificate holds

| Field | Contents |
| --- | --- |
| `serialNumber` | The serial number. |
| `fingerprint` | SHA-256 of the certificate without its signature, as CycloneDX 1.7 defines it. |
| `hashes` | The usual fingerprint, of the whole certificate. |
| `certificateExtensions` | In the certificate's order, written as OpenSSL does, such as `CA:TRUE, pathlen:0`, with `critical;` first if critical. One CycloneDX does not name has its name and number only. |
| `hordwise:certificate-der-base64` | The whole certificate, so that nothing is lost. |
| `hordwise:issued-by` | The certificate that issued it, also in `dependencies`. |

## Where each thing was found

Certificates, keys and software found in a file say where, in CycloneDX's own
field, `evidence.occurrences`. Other tools that read CBOMs can show it:

```json
"evidence": {
  "occurrences": [
    { "location": "/etc/pki/tls/certs/web.pem", "additionalContext": "web01" },
    { "location": "/srv/backup/web.pem", "additionalContext": "web02" }
  ]
}
```

| Field | What it holds |
| --- | --- |
| `location` | The path, as the machine writes it. For a library inside a Java archive, it is the archive, `!` and the path inside. For a Windows certificate store, it is the registry key. |
| `additionalContext` | The machine, in a CBOM made with `hordwise report`. It also names the container or the Windows store, if there is one. |

Something found in several places has an entry for each. Copies that the
[machine report](machine-certificates.md) only counts, such as those in test folders, are not listed.

These have no `evidence`:

- What was found only on the network, or in a package manager's list.
- An authority from the system's own list of trusted roots. The machine's
  `hordwise:trust-store` property has the path of the list.
- A private key that Windows holds, as it has no path.
- A key file whose kind of key is not known. The machine's `hordwise:key-file`
  property has its path.

## Reading the results

Each algorithm and key carries these fields, where they apply.

The security levels are published ratings, mostly NIST's, as known when this
version of Hordwise was released. They can change if a new attack is found.

| Field | Meaning | Examples |
| --- | --- | --- |
| `nistQuantumSecurityLevel` | Strength against a quantum computer, as a NIST category. | 0 for RSA, elliptic curves and Diffie-Hellman, which it could break; 1 to 5 for ML-KEM, ML-DSA, SLH-DSA and hybrids with them (FIPS 203, 204 and 205); 1, 3 and 5 for AES-128, AES-192 and AES-256, which define those categories |
| `classicalSecurityLevel` | Strength in bits against today's computers (NIST SP 800-57 Part 1). | 112: 3DES, RSA 2048. 128: AES-128, P-256, ML-KEM-512. 256: AES-256 |
| `algorithmFamily` | The family, from CycloneDX's list. | AES, SHA-2, ECDH, ML-KEM, HMAC, HKDF |
| `oid` | The algorithm's registered identifier. | 2.16.840.1.101.3.4.1.46 for AES-256-GCM |

An algorithm's `name` is its registered name, such as `secp256r1`. Its
`description` holds anything that Hordwise adds, such as *P-256*, or which
curves a signature scheme allows in TLS 1.2. Two components can therefore have
the same name: use the `bom-ref` to tell them apart.

The signature on a certificate is named with the key that made it, such as
*RSA with SHA-256 (RSA 2048 bits)*.

A hybrid is two key establishment methods used together, one classical and one
post-quantum. Its classical strength is that of the stronger part. A
signature's is that of the weaker of its key and hash.

Hordwise leaves a field out rather than guess:

| Field | Left out for |
| --- | --- |
| `nistQuantumSecurityLevel` | Ciphers other than AES, hashes, MACs, and methods that NIST has not rated, such as sntrup761 |
| `classicalSecurityLevel` | Broken algorithms (MD5, SHA-1, RC4), MACs, key derivations, and where NIST gives none |
| `algorithmFamily` | RSA, hybrid groups and others not on CycloneDX's list |
| `oid` | Where no identifier names it exactly: hybrid groups, elliptic curve Diffie-Hellman, AES in CTR mode, shortened MACs such as `hmac-sha1-96`, OpenSSH's `chacha20-poly1305` |

## Limits

- **Facts only.** A CBOM has no verdicts from your
  [security policy](policies.md) and no post-quantum readiness answers. Those
  are opinions, and are in the other [reports](reports.md). Your own tools
  can apply their own policy, and a CBOM made from scans run with different
  policies never mixes their verdicts.
- **CycloneDX 1.6 tools may refuse it.** Version 1.7 renamed the links between
  components (`relatedCryptographicAssets`) and the curve field
  (`ellipticCurve`).
- **Some details are plain name and value pairs.** CycloneDX has no field for
  things such as settings. Other tools show them as they are or ignore them.
  [CBOM property names](cbom-properties.md) lists them all.

## Next

- [CBOM property names](cbom-properties.md): the details that CycloneDX has no field for.
- [Scan this machine](machine-scans.md): add your machines to the CBOM.
- [Scanning services](service-scans.md): add many services from a list.
